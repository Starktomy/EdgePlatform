use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap},
    net::IpAddr,
    sync::Mutex,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug)]
pub(super) struct Limit {
    pub requests: u32,
    pub seconds: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(super) struct Key {
    pub site: [u8; 16],
    pub rule: [u8; 32],
    pub peer: IpAddr,
}

const CAPACITY: usize = 65_536;
#[derive(Default)]
struct Windows {
    counts: HashMap<Key, u32>,
    expiry: BinaryHeap<Reverse<(Instant, Key)>>,
}

#[derive(Default)]
pub(super) struct Counters(Mutex<Windows>);
impl Counters {
    pub fn exceeded(&self, key: Key, limit: Limit, now: Instant) -> bool {
        let Ok(mut state) = self.0.lock() else {
            return true;
        };
        while state.expiry.peek().is_some_and(|e| (e.0).0 <= now) {
            let Reverse((_, expired)) = state.expiry.pop().unwrap();
            state.counts.remove(&expired);
        }
        if let Some(count) = state.counts.get_mut(&key) {
            *count = count.saturating_add(1);
            return *count > limit.requests;
        }
        // Do not evict a live window under churn and accidentally reset a hot IP.
        if state.counts.len() >= CAPACITY {
            return true;
        }
        state.expiry.push(Reverse((
            now + Duration::from_secs(limit.seconds.into()),
            key,
        )));
        state.counts.insert(key, 1);
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn window_is_site_rule_and_peer_scoped_and_does_not_slide() {
        let key = Key {
            site: [1; 16],
            rule: [2; 32],
            peer: "::1".parse().unwrap(),
        };
        let now = Instant::now();
        let c = Counters::default();
        let limit = Limit {
            requests: 1,
            seconds: 10,
        };
        assert!(!c.exceeded(key, limit, now));
        assert!(c.exceeded(key, limit, now + Duration::from_secs(9)));
        for different in [
            Key {
                site: [3; 16],
                ..key
            },
            Key {
                peer: "127.0.0.1".parse().unwrap(),
                ..key
            },
            Key {
                rule: [4; 32],
                ..key
            },
        ] {
            assert!(!c.exceeded(different, limit, now + Duration::from_secs(9)));
        }
        assert!(!c.exceeded(key, limit, now + Duration::from_secs(10)));
    }
}
