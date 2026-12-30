// A flight owns only the right to publish. Waiters always perform their own
// cache lookup and response inspection. No private origin result is broadcast.
use super::Key;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::watch;

#[derive(Default)]
pub struct Flights(Mutex<HashMap<Key, watch::Sender<()>>>);
pub struct Leader(Arc<Flights>, Key);
impl Drop for Leader {
    fn drop(&mut self) {
        if let Ok(mut flights) = self.0.0.lock() {
            flights.remove(&self.1);
        }
    }
}
pub enum Admission {
    Lead(Leader),
    Recheck,
    Direct,
}
impl Flights {
    pub async fn enter(self: &Arc<Self>, key: Key) -> Admission {
        let mut rx = {
            let Ok(mut map) = self.0.lock() else {
                return Admission::Direct;
            };
            if let Some(tx) = map.get(&key) {
                if tx.receiver_count() >= 128 {
                    return Admission::Direct;
                }
                tx.subscribe()
            } else {
                if map.len() >= 1024 {
                    return Admission::Direct;
                }
                let (tx, _) = watch::channel(());
                map.insert(key, tx);
                return Admission::Lead(Leader(self.clone(), key));
            }
        };
        if tokio::time::timeout(Duration::from_secs(5), rx.changed())
            .await
            .is_ok()
        {
            Admission::Recheck
        } else {
            Admission::Direct
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn cancellation_wakes_waiters_and_caps_each_queue() {
        let set = Arc::new(Flights::default());
        let Admission::Lead(first) = set.enter([0; 32]).await else {
            panic!()
        };
        let mut tasks = vec![];
        for _ in 0..128 {
            let set = set.clone();
            tasks.push(tokio::spawn(async move { set.enter([0; 32]).await }));
        }
        while set.0.lock().unwrap()[&[0; 32]].receiver_count() != 128 {
            tokio::task::yield_now().await
        }
        assert!(matches!(set.enter([0; 32]).await, Admission::Direct));
        assert!(matches!(set.enter([1; 32]).await, Admission::Lead(_)));
        drop(first);
        for task in tasks {
            assert!(matches!(task.await.unwrap(), Admission::Recheck));
        }
        assert!(set.0.lock().unwrap().is_empty());
    }
}
