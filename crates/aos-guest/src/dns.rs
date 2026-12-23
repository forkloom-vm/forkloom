//! DNS inside a Firecracker guest with a network (R-030 design, section 7): `127.0.0.1:53`, UDP
//! and TCP, whose queries are carried over TCP to the World's gateway on the host.
//!
//! This is a convenience for resolvers, not a security boundary. It copies messages and only
//! looks at one to say that there is no answer.

#![forbid(unsafe_code)]

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

/// Where the workload's resolver asks.
pub const DNS_LISTEN: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 53);
/// The World's gateway.
pub const DNS_GATEWAY: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 1), 53);

/// Queries under way at once; the gateway takes no more connections than this.
const WORKERS: usize = 16;
/// Queries that wait for one of the [`WORKERS`]; more fail at once.
const WAITING: usize = 16;
/// Longest query the gateway takes, and longest message without EDNS.
const MAX_MESSAGE: usize = 512;
/// For one query, connecting included; also for a TCP client to send one.
const TIMEOUT: Duration = Duration::from_secs(5);
const STACK: usize = 128 * 1024;

const HEADER: usize = 12;
const SERVFAIL: u8 = 2;
const NXDOMAIN: u8 = 3;

enum Job {
    Udp(Vec<u8>, std::net::SocketAddr),
    Tcp(TcpStream),
}

/// Answer queries at `udp` and `tcp` with what `gateway` says, on threads of their own.
pub fn serve(udp: UdpSocket, tcp: TcpListener, gateway: SocketAddrV4) -> io::Result<()> {
    let udp = Arc::new(udp);
    let (jobs, queue) = sync_channel(WAITING);
    let queue = Arc::new(Mutex::new(queue));
    for _ in 0..WORKERS {
        let (queue, udp) = (Arc::clone(&queue), Arc::clone(&udp));
        spawn(move || work(&queue, &udp, gateway))?;
    }
    let tcp_jobs = jobs.clone();
    spawn(move || receive(&udp, &jobs))?;
    spawn(move || {
        loop {
            match tcp.accept() {
                // Without a place the connection is simply closed.
                Ok((c, _)) => drop(tcp_jobs.try_send(Job::Tcp(c))),
                Err(_) => thread::sleep(Duration::from_millis(50)),
            }
        }
    })
}

fn spawn(f: impl FnOnce() + Send + 'static) -> io::Result<()> {
    thread::Builder::new()
        .name("aos-guest-dns".to_owned())
        .stack_size(STACK)
        .spawn(f)
        .map(drop)
}

fn receive(udp: &UdpSocket, jobs: &SyncSender<Job>) {
    // One more byte shows that a message was too long.
    let mut buf = [0; MAX_MESSAGE + 1];
    loop {
        let (n, from) = match udp.recv_from(&mut buf) {
            Ok(r) => r,
            Err(_) => {
                thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        let query = &buf[..n];
        if n <= MAX_MESSAGE {
            match jobs.try_send(Job::Udp(query.to_vec(), from)) {
                Ok(()) => continue,
                Err(TrySendError::Full(_)) => {}
                Err(TrySendError::Disconnected(_)) => return,
            }
        }
        if let Some(m) = no_answer(query, SERVFAIL) {
            let _ = udp.send_to(&m, from);
        }
    }
}

fn work(queue: &Mutex<Receiver<Job>>, udp: &UdpSocket, gateway: SocketAddrV4) {
    loop {
        let job = queue.lock().unwrap_or_else(PoisonError::into_inner).recv();
        match job {
            Ok(Job::Udp(query, from)) => {
                if let Some(m) = answer(&query, gateway) {
                    let _ = udp.send_to(&m, from);
                }
            }
            Ok(Job::Tcp(client)) => {
                let _ = serve_tcp(client, gateway);
            }
            Err(_) => return,
        }
    }
}

/// Queries of one TCP client, one after the other, until it is done or silent.
fn serve_tcp(mut client: TcpStream, gateway: SocketAddrV4) -> io::Result<()> {
    client.set_write_timeout(Some(TIMEOUT))?;
    loop {
        let query = read_message(&mut client, Instant::now() + TIMEOUT)?;
        let Some(m) = answer(&query, gateway) else {
            return Ok(());
        };
        client.write_all(&framed(&m)?)?;
    }
}

/// The gateway's answer, or that there is none; `None` for what is no query.
///
/// Nobody listens in a world without routes. Then no name is allowed, and the answer is the
/// gateway's for such names: some resolvers go on asking for seconds after a `SERVFAIL`.
fn answer(query: &[u8], gateway: SocketAddrV4) -> Option<Vec<u8>> {
    match ask(query, gateway) {
        Ok(m) => Some(m),
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => no_answer(query, NXDOMAIN),
        Err(_) => no_answer(query, SERVFAIL),
    }
}

fn ask(query: &[u8], gateway: SocketAddrV4) -> io::Result<Vec<u8>> {
    let until = Instant::now() + TIMEOUT;
    let mut s = TcpStream::connect_timeout(&gateway.into(), TIMEOUT)?;
    s.set_write_timeout(Some(TIMEOUT))?;
    s.write_all(&framed(query)?)?;
    // The sending side stays open: the gateway frees its place as soon as it sees the end after
    // its answer, but has to wait a while when the end came first.
    read_message(&mut s, until)
}

/// A message with its length in front, in one piece.
fn framed(m: &[u8]) -> io::Result<Vec<u8>> {
    let len = u16::try_from(m.len()).map_err(io::Error::other)?;
    Ok([&len.to_be_bytes(), m].concat())
}

fn read_message(s: &mut TcpStream, until: Instant) -> io::Result<Vec<u8>> {
    let mut len = [0; 2];
    read_exact_until(s, &mut len, until)?;
    let len = usize::from(u16::from_be_bytes(len));
    if !(HEADER..=MAX_MESSAGE).contains(&len) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut m = vec![0; len];
    read_exact_until(s, &mut m, until)?;
    Ok(m)
}

fn read_exact_until(s: &mut TcpStream, mut buf: &mut [u8], until: Instant) -> io::Result<()> {
    while !buf.is_empty() {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        s.set_read_timeout(Some(left))?;
        match s.read(buf) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => buf = &mut buf[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// An answer to `query` with only `code`; `None` if that is no query. It repeats the question,
/// because resolvers ignore an answer without it and then wait for another.
fn no_answer(query: &[u8], code: u8) -> Option<Vec<u8>> {
    if query.len() < HEADER || query[2] & 0x80 != 0 {
        return None;
    }
    let question = match query[4..6] {
        [0, 1] => question_end(query),
        _ => None,
    };
    let mut m = query[..question.unwrap_or(HEADER)].to_vec();
    // An answer, with the query's opcode and its "recursion desired".
    m[2] = 0x80 | (query[2] & 0x79);
    // "Recursion available".
    m[3] = 0x80 | code;
    m[4..HEADER].fill(0);
    m[5] = u8::from(question.is_some());
    Some(m)
}

/// Where the first question of `m` ends, if it is whole and its name is not compressed.
fn question_end(m: &[u8]) -> Option<usize> {
    let mut at = HEADER;
    loop {
        match *m.get(at)? {
            0 => break,
            n @ 1..=63 => at += 1 + usize::from(n),
            _ => return None,
        }
    }
    let end = at + 1 + 4;
    (end <= m.len()).then_some(end)
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use super::*;

    const SOON: Duration = Duration::from_secs(10);

    /// `A` of `a<n>.test`, with an EDNS record after the question.
    fn query(n: u8) -> Vec<u8> {
        let mut q = vec![n, 7, 0x01, 0x20, 0, 1, 0, 0, 0, 0, 0, 1];
        q.extend([2, b'a', b'0' + n % 10, 4]);
        q.extend(b"test\0\0\x01\0\x01");
        q.extend([0, 0, 41, 4, 0xd0, 0, 0, 0, 0, 0, 0]);
        q
    }

    fn failure(n: u8, code: u8) -> Vec<u8> {
        let mut m = vec![n, 7, 0x81, 0x80 | code, 0, 1, 0, 0, 0, 0, 0, 0];
        m.extend([2, b'a', b'0' + n % 10, 4]);
        m.extend(b"test\0\0\x01\0\x01");
        m
    }

    fn start(gateway: SocketAddr) -> (SocketAddr, SocketAddr) {
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = (udp.local_addr().unwrap(), tcp.local_addr().unwrap());
        let SocketAddr::V4(gateway) = gateway else {
            unreachable!()
        };
        serve(udp, tcp, gateway).unwrap();
        at
    }

    fn client() -> UdpSocket {
        let c = UdpSocket::bind("127.0.0.1:0").unwrap();
        c.set_read_timeout(Some(SOON)).unwrap();
        c
    }

    fn recv(c: &UdpSocket) -> Vec<u8> {
        let mut buf = [0; 600];
        let n = c.recv(&mut buf).unwrap();
        buf[..n].to_vec()
    }

    #[test]
    fn a_failure_repeats_the_question_and_nothing_else() {
        assert_eq!(no_answer(&query(3), 2).unwrap(), failure(3, 2));
        // An answer, or too short for a header: no reply, or two servers could go on forever.
        assert_eq!(no_answer(&failure(3, 2), 2), None);
        assert_eq!(no_answer(&query(3)[..11], 2), None);
        // A cut or compressed question is left out.
        let header = [3, 7, 0x81, 0x82, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut compressed = query(3);
        compressed[12] = 0xc0;
        for q in [&query(3)[..20], &query(3)[..24], &compressed] {
            assert_eq!(no_answer(q, 2).unwrap(), header);
        }
    }

    /// The gateway keeps its place for a while when the client's side ends before the answer.
    #[test]
    fn answers_pass_through_and_the_gateway_sees_the_end_only_after_its_answer() {
        let gateway = TcpListener::bind("127.0.0.1:0").unwrap();
        let (udp, tcp) = start(gateway.local_addr().unwrap());
        let served = thread::spawn(move || {
            for _ in 0..3 {
                let (mut s, _) = gateway.accept().unwrap();
                let q = read_message(&mut s, Instant::now() + SOON).unwrap();
                s.set_read_timeout(Some(Duration::from_millis(100)))
                    .unwrap();
                let early = s.read(&mut [0]);
                assert!(early.is_err(), "ended before the answer");
                let answer = [&q[..12], b"answer"].concat();
                s.write_all(&framed(&answer).unwrap()).unwrap();
                s.set_read_timeout(Some(SOON)).unwrap();
                assert_eq!(s.read(&mut [0]).unwrap(), 0);
            }
        });
        let c = client();
        c.send_to(&query(1), udp).unwrap();
        assert_eq!(recv(&c), [&query(1)[..12], b"answer"].concat());
        // Two queries on one connection.
        let mut c = TcpStream::connect(tcp).unwrap();
        for n in [2, 3] {
            c.write_all(&framed(&query(n)).unwrap()).unwrap();
            let got = read_message(&mut c, Instant::now() + SOON).unwrap();
            assert_eq!(got, [&query(n)[..12], b"answer"].concat());
        }
        served.join().unwrap();
    }

    #[test]
    fn without_a_gateway_no_name_exists_and_a_broken_gateway_is_a_failure() {
        let nobody = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = nobody.local_addr().unwrap();
        drop(nobody);
        let (udp, _) = start(addr);
        let c = client();
        let asked = Instant::now();
        c.send_to(&query(4), udp).unwrap();
        assert_eq!(recv(&c), failure(4, NXDOMAIN));
        let mut long = query(5);
        long.resize(MAX_MESSAGE + 1, 0);
        c.send_to(&long, udp).unwrap();
        assert_eq!(recv(&c), failure(5, SERVFAIL));
        let gateway = TcpListener::bind("127.0.0.1:0").unwrap();
        let (udp, _) = start(gateway.local_addr().unwrap());
        thread::spawn(move || drop(gateway.accept()));
        c.send_to(&query(6), udp).unwrap();
        assert_eq!(recv(&c), failure(6, SERVFAIL));
        assert!(asked.elapsed() < TIMEOUT);
    }

    #[test]
    fn thirty_two_queries_at_once_are_answered_over_sixteen_connections() {
        let gateway = TcpListener::bind("127.0.0.1:0").unwrap();
        gateway.set_nonblocking(true).unwrap();
        let (udp, _) = start(gateway.local_addr().unwrap());
        let c = client();
        let send = |ns: std::ops::Range<u8>| {
            for n in ns {
                c.send_to(&query(n), udp).unwrap();
            }
        };
        send(0..16);
        let mut answered = 0;
        while answered < 32 {
            // Nobody is answered before every worker has connected.
            let mut held = Vec::new();
            let end = Instant::now() + SOON;
            while held.len() < WORKERS {
                match gateway.accept() {
                    Ok((s, _)) => held.push(s),
                    Err(_) => {
                        assert!(Instant::now() < end, "only {} connections", held.len());
                        thread::sleep(Duration::from_millis(5));
                    }
                }
            }
            thread::sleep(Duration::from_millis(100));
            if answered == 0 {
                // These wait, and are asked once the first are answered.
                send(16..32);
                thread::sleep(Duration::from_millis(100));
            }
            assert!(gateway.accept().is_err(), "more than {WORKERS} at once");
            for mut s in held {
                s.set_nonblocking(false).unwrap();
                let q = read_message(&mut s, Instant::now() + SOON).unwrap();
                s.write_all(&framed(&[&q[..12], b"answer"].concat()).unwrap())
                    .unwrap();
                answered += 1;
            }
        }
        let mut ids: Vec<u8> = (0..32)
            .map(|_| {
                let m = recv(&c);
                assert!(m.ends_with(b"answer"), "{m:?}");
                m[0]
            })
            .collect();
        ids.sort_unstable();
        assert_eq!(ids, (0..32).collect::<Vec<u8>>());
    }
}
