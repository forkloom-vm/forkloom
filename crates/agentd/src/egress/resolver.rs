//! DNS on threads of its own. `getaddrinfo` blocks and cannot be cancelled; on tokio's blocking
//! pool a slow name server would starve `CreateWorld`, `Checkpoint` and `DestroyWorld`.

use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::{Arc, Mutex, PoisonError, mpsc};

use tokio::sync::{OwnedSemaphorePermit, oneshot};

const THREADS: usize = 8;

/// A world's place and its owner's.
pub(super) type Places = [OwnedSemaphorePermit; 2];

/// Resolves a name and port. May block.
pub type Resolve = Arc<dyn Fn(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + Sync>;

/// The system's resolver, asked for `host` and nothing else. Without the dot at the end it would try
/// the search domains of `/etc/resolv.conf` first. In a cluster these belong to the cluster, and
/// whoever may create a service there could stand in for a name outside.
pub(super) fn system() -> Resolve {
    Arc::new(|host, port| Ok((format!("{host}."), port).to_socket_addrs()?.collect()))
}

struct Job {
    host: String,
    port: u16,
    /// The world's only place and one of its owner's. They are held until the thread is free again,
    /// not until the caller gives up, so nobody can ever occupy more threads than that.
    _places: Places,
    answer: oneshot::Sender<io::Result<Vec<SocketAddr>>>,
}

/// The resolver threads. They end when the pool is dropped.
pub(super) struct Pool {
    jobs: mpsc::Sender<Job>,
}

impl Pool {
    pub(super) fn start(resolve: Resolve) -> io::Result<Self> {
        let (jobs, queue) = mpsc::channel::<Job>();
        let queue = Arc::new(Mutex::new(queue));
        for _ in 0..THREADS {
            let (queue, resolve) = (Arc::clone(&queue), Arc::clone(&resolve));
            std::thread::Builder::new()
                .name("agentd-dns".into())
                .spawn(move || {
                    loop {
                        let job = queue.lock().unwrap_or_else(PoisonError::into_inner).recv();
                        let Ok(job) = job else { return };
                        if !job.answer.is_closed() {
                            let _ = job.answer.send(resolve(&job.host, job.port));
                        }
                    }
                })?;
        }
        Ok(Self { jobs })
    }

    /// Resolve on one of the threads, holding `places` for as long as that takes.
    pub(super) async fn resolve(
        &self,
        host: String,
        port: u16,
        places: Places,
    ) -> io::Result<Vec<SocketAddr>> {
        let (answer, wait) = oneshot::channel();
        let job = Job {
            host,
            port,
            _places: places,
            answer,
        };
        let gone = || io::Error::other("the resolver threads are gone");
        self.jobs.send(job).map_err(|_| gone())?;
        wait.await.map_err(|_| gone())?
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::sync::Semaphore;

    use super::*;

    #[tokio::test]
    async fn a_name_nobody_waits_for_still_holds_its_place_until_the_thread_is_free() {
        let (release, hold) = mpsc::channel::<()>();
        let hold = Mutex::new(hold);
        let pool = Pool::start(Arc::new(move |host: &str, port| {
            if host == "slow.test" {
                let _ = hold.lock().unwrap().recv();
            }
            Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))])
        }))
        .unwrap();
        let world = Arc::new(Semaphore::new(1));
        let place = || Arc::clone(&world).try_acquire_owned();
        let any = || Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
        let slow = pool.resolve("slow.test".into(), 1, [any(), place().unwrap()]);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), slow)
                .await
                .is_err()
        );
        assert!(place().is_err(), "the thread is still busy for this world");
        // Another world is served meanwhile.
        let other = pool.resolve("a.test".into(), 7, [any(), any()]).await;
        assert_eq!(other.unwrap()[0].port(), 7);
        release.send(()).unwrap();
        let back = tokio::time::timeout(Duration::from_secs(5), Arc::clone(&world).acquire_owned());
        let _place = back.await.unwrap().unwrap();
    }
}
