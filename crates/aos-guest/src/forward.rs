//! Egress inside a Firecracker guest: a TCP port on loopback whose connections are carried over
//! vsock to the World's gateway on the host (R-023 design, section 8).
//!
//! This is a convenience for HTTP clients, not a security boundary: root in the guest can open
//! the vsock connection itself. It copies bytes and knows nothing about HTTP.

#![forbid(unsafe_code)]

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddrV4, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

/// Where the workload reaches the gateway.
pub const EGRESS_LISTEN: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 19080);
/// The host's vsock port for egress.
pub const EGRESS_VSOCK_PORT: u32 = 1080;
/// Most connections at once; the gateway has the same limit.
pub const MAX_CONNECTIONS: usize = 64;

const BUFFER: usize = 16 * 1024;
const STACK: usize = 128 * 1024;

/// A place among the [`MAX_CONNECTIONS`].
struct Place(Arc<AtomicUsize>);

impl Place {
    fn take(open: &Arc<AtomicUsize>) -> Option<Self> {
        let place = Self(Arc::clone(open));
        // Dropping `place` gives it back when there was none.
        (open.fetch_add(1, Ordering::AcqRel) < MAX_CONNECTIONS).then_some(place)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Forward every connection of `listener` over a socket from `dial`, forever. `dial` runs on
/// the connection's own thread. Its result is any stream socket; vsock has no type in `std`,
/// and `UnixStream` only makes calls that work on every kind.
pub fn serve<D>(listener: &TcpListener, open: &Arc<AtomicUsize>, dial: D) -> !
where
    D: Fn() -> io::Result<UnixStream> + Clone + Send + 'static,
{
    loop {
        let client = match listener.accept() {
            Ok((c, _)) => c,
            Err(_) => {
                thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        // Over the limit, or without a thread, the connection is simply closed.
        let Some(place) = Place::take(open) else {
            continue;
        };
        let dial = dial.clone();
        let _ = thread::Builder::new()
            .name("aos-guest-egress".to_owned())
            .stack_size(STACK)
            .spawn(move || {
                let _place = place;
                if let Ok(host) = dial() {
                    let _ = relay(client, host);
                }
            });
    }
}

/// Copy both ways until both directions have ended. The client may end its direction first and
/// still get an answer. The gateway ends its own only when it is done with the connection, so
/// that ends the other direction too: an idle client would keep its place otherwise.
///
/// Both sockets are closed only at the end: closing one while the other thread still blocks on
/// it would not wake that thread, and could leave it with a reused fd number.
fn relay(client: TcpStream, host: UnixStream) -> io::Result<()> {
    let _ = client.set_nodelay(true);
    let (mut client_rd, mut host_wr) = (client.try_clone()?, host.try_clone()?);
    let back = thread::Builder::new()
        .name("aos-guest-egress".to_owned())
        .stack_size(STACK)
        .spawn({
            let (mut client, mut host) = (client.try_clone()?, host.try_clone()?);
            move || {
                let _ = pump(&mut host, &mut client);
                end(&client, &host);
            }
        })?;
    let done = pump(&mut client_rd, &mut host_wr).and_then(|()| host.shutdown(Shutdown::Write));
    if done.is_err() {
        end(&client, &host);
    }
    let _ = back.join();
    Ok(())
}

/// End both directions. `shutdown` wakes a thread that blocks on either socket; what was already
/// written still arrives.
fn end(client: &TcpStream, host: &UnixStream) {
    let _ = client.shutdown(Shutdown::Both);
    let _ = host.shutdown(Shutdown::Both);
}

fn pump(from: &mut impl Read, to: &mut impl Write) -> io::Result<()> {
    let mut buf = vec![0; BUFFER];
    loop {
        match from.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => to.write_all(&buf[..n])?,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::os::unix::net::UnixListener;
    use std::time::Instant;

    use super::*;

    struct Rig {
        addr: SocketAddr,
        open: Arc<AtomicUsize>,
        host: UnixListener,
        path: std::path::PathBuf,
    }

    impl Rig {
        fn new(tag: &str) -> Self {
            let path = std::env::temp_dir().join(format!("aos-fwd-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_file(&path);
            let host = UnixListener::bind(&path).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let open = Arc::new(AtomicUsize::new(0));
            let (o, p) = (Arc::clone(&open), path.clone());
            thread::spawn(move || serve(&listener, &o, move || UnixStream::connect(&p)));
            Self {
                addr,
                open,
                host,
                path,
            }
        }

        fn connect(&self) -> TcpStream {
            let c = TcpStream::connect(self.addr).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            c
        }

        fn all_returned(&self) {
            let end = Instant::now() + Duration::from_secs(5);
            while self.open.load(Ordering::SeqCst) != 0 {
                assert!(Instant::now() < end, "places were not returned");
                thread::sleep(Duration::from_millis(5));
            }
        }
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    #[test]
    fn a_half_close_passes_through_and_the_answer_still_arrives() {
        let rig = Rig::new("half");
        let mut c = rig.connect();
        let (mut h, _) = rig.host.accept().unwrap();
        let sent = vec![7u8; 300_000];
        let writer = thread::spawn({
            let (mut c, sent) = (c.try_clone().unwrap(), sent.clone());
            move || {
                c.write_all(&sent).unwrap();
                c.shutdown(Shutdown::Write).unwrap();
            }
        });
        let mut got = Vec::new();
        h.read_to_end(&mut got).unwrap();
        writer.join().unwrap();
        assert!(got == sent);
        h.write_all(b"answer").unwrap();
        drop(h);
        let mut answer = String::new();
        c.read_to_string(&mut answer).unwrap();
        assert_eq!(answer, "answer");
        rig.all_returned();
    }

    #[test]
    fn an_idle_client_does_not_keep_its_place_once_the_host_side_has_ended() {
        let rig = Rig::new("idle");
        let mut c = rig.connect();
        let (mut h, _) = rig.host.accept().unwrap();
        h.write_all(b"answer").unwrap();
        drop(h);
        rig.all_returned();
        let mut answer = String::new();
        c.read_to_string(&mut answer).unwrap();
        assert_eq!(answer, "answer");
    }

    #[test]
    fn an_idle_client_is_woken_when_the_host_side_breaks() {
        let rig = Rig::new("break");
        let mut c = rig.connect();
        let (h, _) = rig.host.accept().unwrap();
        // Unread data turns the close into a reset, as a snapshot does to vsock.
        c.write_all(b"never read").unwrap();
        thread::sleep(Duration::from_millis(100));
        drop(h);
        assert!(matches!(c.read(&mut [0; 8]), Ok(0) | Err(_)));
        rig.all_returned();
    }

    #[test]
    fn connections_over_the_limit_or_without_a_gateway_are_closed() {
        let rig = Rig::new("limit");
        let held: Vec<_> = (0..MAX_CONNECTIONS)
            .map(|_| (rig.connect(), rig.host.accept().unwrap()))
            .collect();
        assert_eq!(rig.connect().read(&mut [0; 1]).unwrap(), 0);
        drop(held);
        rig.all_returned();
        std::fs::remove_file(&rig.path).unwrap();
        assert_eq!(rig.connect().read(&mut [0; 1]).unwrap(), 0);
        rig.all_returned();
    }
}
