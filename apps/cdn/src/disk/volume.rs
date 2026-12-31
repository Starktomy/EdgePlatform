use rustix::fs::{fstat, fstatvfs};
use std::{
    collections::HashMap,
    fs::File,
    io,
    sync::{Arc, Mutex, Weak},
};

type Pending = Mutex<u64>;

/// Tracks in-flight disk space reservations per filesystem `st_dev` so
/// concurrent object and media fills sharing one mount cannot over-commit space.
#[derive(Clone, Default)]
pub struct VolumeLedger(Arc<Mutex<HashMap<u64, Weak<Pending>>>>);

#[derive(Clone)]
pub(crate) struct Volume(Arc<Pending>);

pub(crate) struct Reservation {
    volume: Volume,
    remaining: u64,
}

impl VolumeLedger {
    pub(crate) fn volume(&self, dir: &File) -> io::Result<Volume> {
        let stat = fstat(dir).map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
        let device = stat.st_dev;
        let mut devices = self
            .0
            .lock()
            .map_err(|_| io::Error::other("volume ledger poisoned"))?;
        let entry = devices.entry(device).or_default();
        let pending = entry.upgrade().unwrap_or_else(|| {
            let pending = Arc::new(Mutex::new(0));
            *entry = Arc::downgrade(&pending);
            pending
        });
        Ok(Volume(pending))
    }
}

impl Volume {
    pub(crate) fn reserve(&self, dir: &File, bytes: u64) -> io::Result<Reservation> {
        let mut pending = self
            .0
            .lock()
            .map_err(|_| io::Error::other("volume reservation lock poisoned"))?;
        let fs = fstatvfs(dir).map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
        let unit = fs.f_frsize.max(1);
        let needed = bytes.div_ceil(unit).saturating_mul(unit);
        if !room_for_fill(&fs, *pending, needed) {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "cache filesystem reserve",
            ));
        }
        *pending = pending.saturating_add(needed);
        Ok(Reservation {
            volume: self.clone(),
            remaining: needed,
        })
    }
}

pub(super) fn room_for_fill(fs: &rustix::fs::StatVfs, pending: u64, bytes: u64) -> bool {
    let unit = fs.f_frsize.max(1);
    let total = fs.f_blocks.saturating_mul(unit);
    let reserve = (total / 50).clamp(1 << 20, 256 << 20);
    let needed = bytes.div_ceil(unit).saturating_mul(unit);
    let available = fs.f_bavail.saturating_mul(unit);
    available >= reserve.saturating_add(needed).saturating_add(pending)
        && (fs.f_files == 0 || fs.f_favail > 32)
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if self.remaining > 0
            && let Ok(mut pending) = self.volume.0.lock()
        {
            *pending = pending.saturating_sub(self.remaining);
            self.remaining = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volume_ledger_tracks_and_releases_reservations_by_device() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = File::open(tmp.path()).unwrap();
        let ledger = VolumeLedger::default();
        let v1 = ledger.volume(&dir).unwrap();
        let v2 = ledger.volume(&dir).unwrap();
        assert!(Arc::ptr_eq(&v1.0, &v2.0));

        let r1 = v1.reserve(&dir, 4096).unwrap();
        let r2 = v2.reserve(&dir, 8192).unwrap();
        assert!(*v1.0.lock().unwrap() >= 12288);
        drop(r1);
        assert!(*v1.0.lock().unwrap() >= 8192);
        drop(r2);
        assert_eq!(*v1.0.lock().unwrap(), 0);
    }
}
