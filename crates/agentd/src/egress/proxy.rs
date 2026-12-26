//! The proxy through which some networks reach everything outside (R-042 design, D7 and D8).
//!
//! `agentd` asks it for each connection with `CONNECT`, and the gateway gets the connection when the
//! proxy has made its own. So the gateway needs no configuration for it, and never has the password.
//! The operator chose the proxy, but `agentd` runs as root: of an answer it reads the status and
//! looks for the end.

use std::net::{IpAddr, SocketAddr};

use aos_gw::ConnectFailure;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

/// Longest head of an answer.
const MAX_HEAD: usize = 8 * 1024;

/// Where the proxy is, and what it wants to know. No `Debug`: it holds a password.
pub(super) struct Proxy {
    pub(super) at: At,
    /// `Basic` credentials, encoded.
    credentials: Option<Zeroizing<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum At {
    Name(String, u16),
    Address(SocketAddr),
}

impl Proxy {
    /// `login`: user name and password. An error says nothing about them.
    pub(super) fn new(at: At, login: Option<(&str, &str)>) -> Result<Self, &'static str> {
        if let Some((user, password)) = login
            && (user.contains(':') || user.chars().chain(password.chars()).any(char::is_control))
        {
            return Err("username or password has a character that cannot be sent");
        }
        if matches!(&at, At::Address(a) if !may_be_at(a.ip())) {
            return Err("address is link-local or a cloud's metadata service");
        }
        let encode = |(user, password)| {
            let plain = Zeroizing::new([user, ":", password].concat());
            Zeroizing::new(aos_guest::base64::encode(plain.as_bytes()))
        };
        Ok(Self {
            at,
            credentials: login.map(encode),
        })
    }

    /// Have the proxy at the other end of `s` connect it to `host`. Whatever comes after its answer
    /// is from there, and stays in `s`.
    pub(super) async fn connect(
        &self,
        s: &mut TcpStream,
        host: &str,
        port: u16,
    ) -> Result<(), ConnectFailure> {
        let to = format!("{host}:{port}");
        let login = match &self.credentials {
            Some(c) => ["Proxy-Authorization: Basic ", c, "\r\n"],
            None => [""; 3],
        };
        let [a, b, c] = login;
        let ask = [
            "CONNECT ",
            &to,
            " HTTP/1.1\r\nHost: ",
            &to,
            "\r\n",
            a,
            b,
            c,
            "\r\n",
        ];
        let ask = Zeroizing::new(ask.concat());
        let gone = |_| ConnectFailure::Proxy;
        s.write_all(ask.as_bytes()).await.map_err(gone)?;
        let head = head(s).await.map_err(gone)?;
        head.is_some_and(|h| is_success(&h))
            .then_some(())
            .ok_or(ConnectFailure::Proxy)
    }
}

/// The operator names the proxy, but a name may lead elsewhere one day.
pub(super) fn may_be_at(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => !v4.is_link_local() && !super::config::never_listed(ip.to_canonical()),
        IpAddr::V6(v6) => v6.is_loopback() || !super::config::never_listed(ip),
    }
}

/// The head of the answer with the empty line at its end, and nothing beyond. `None` if it is too
/// long or `s` ends before.
async fn head(s: &mut TcpStream) -> std::io::Result<Option<Vec<u8>>> {
    let (mut head, mut chunk) = (Vec::new(), [0; 1024]);
    loop {
        let n = s.peek(&mut chunk).await?;
        let before = head.len();
        head.extend_from_slice(&chunk[..n]);
        // Its end may have begun in the last chunk.
        let from = before.saturating_sub(3);
        let end = head[from..].windows(4).position(|w| w == b"\r\n\r\n");
        let end = end.map(|i| from + i + 4);
        head.truncate(end.unwrap_or(head.len()));
        if n == 0 || head.len() > MAX_HEAD {
            return Ok(None);
        }
        // What has been looked at is taken, so that the next look waits for more.
        s.read_exact(&mut chunk[..head.len() - before]).await?;
        if end.is_some() {
            return Ok(Some(head));
        }
    }
}

/// `HTTP/1.0` or `HTTP/1.1` and a status of 2xx. No line may end in a mere `\n`: with a proxy that
/// ends them so, `head` would go on into what the upstream sent.
fn is_success(head: &[u8]) -> bool {
    let version = head.starts_with(b"HTTP/1.0 ") || head.starts_with(b"HTTP/1.1 ");
    version
        && !head.windows(2).any(|w| w[1] == b'\n' && w[0] != b'\r')
        && matches!(&head[9..], [b'2', a, b, rest @ ..]
            if a.is_ascii_digit() && b.is_ascii_digit()
                && (rest.starts_with(b" ") || rest.starts_with(b"\r\n")))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::net::TcpListener;
    use tokio::time::{Instant, sleep, timeout};

    use super::*;

    const OK: &str = "HTTP/1.1 200 Connection established\r\n\r\n";

    /// What becomes of a connection when the proxy sends `parts`, one after the other, and then
    /// closes it if `closes`: what it asked, the outcome, and what is left to read.
    async fn answered(
        proxy: &Proxy,
        parts: &[&str],
        closes: bool,
    ) -> (String, Result<(), ConnectFailure>, Vec<u8>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut s = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (mut there, _) = l.accept().await.unwrap();
        let answers = async {
            let mut ask = Vec::new();
            while !ask.ends_with(b"\r\n\r\n") {
                assert_ne!(there.read_buf(&mut ask).await.unwrap(), 0);
            }
            there.set_nodelay(true).unwrap();
            for p in parts {
                // Fails when the other end has read enough.
                let _ = there.write_all(p.as_bytes()).await;
                sleep(Duration::from_millis(5)).await;
            }
            if closes {
                let _ = there.shutdown().await;
            }
            (String::from_utf8(ask).unwrap(), there)
        };
        let connect = timeout(
            Duration::from_millis(500),
            proxy.connect(&mut s, "a.test", 443),
        );
        let ((ask, there), res) = tokio::join!(answers, connect);
        drop(there);
        let mut rest = Vec::new();
        let _ = s.read_to_end(&mut rest).await;
        (ask, res.unwrap_or(Err(ConnectFailure::Connect)), rest)
    }

    fn proxy(login: Option<(&str, &str)>) -> Proxy {
        Proxy::new(At::Name("p.test".into(), 3128), login).unwrap()
    }

    #[tokio::test]
    async fn it_is_asked_with_the_name_and_the_credentials() {
        let (ask, res, _) = answered(&proxy(None), &[OK], true).await;
        assert_eq!(
            ask,
            "CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n\r\n"
        );
        assert_eq!(res, Ok(()));
        // RFC 7617, section 2.
        let p = proxy(Some(("Aladdin", "open sesame")));
        let (ask, _, _) = answered(&p, &[OK], true).await;
        assert!(
            ask.ends_with("\r\nProxy-Authorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==\r\n\r\n")
        );
        let at = || At::Name("p.test".into(), 1);
        for (user, password) in [("a:b", "c"), ("a\r\nX: y", "c"), ("a", "b\n"), ("a", "\0")] {
            assert!(Proxy::new(at(), Some((user, password))).is_err());
        }
        assert!(Proxy::new(at(), Some(("", "a:b"))).is_ok());
    }

    #[tokio::test]
    async fn what_comes_after_the_answer_is_left_however_it_arrives() {
        let long = format!("HTTP/1.0 299 \r\nX: {}\r\n\r\n", "y".repeat(8000));
        for parts in [
            &["HTTP/1.1 200 OK\r\nVia: x\r\n\r\nSSH-2.0-first"][..],
            &["HTTP/1.1 200\r\n\r\n", "SSH-2.0-first"],
            &["H", "TTP/1.1 200 OK\r\n", "\r", "\nSSH-2.0-first"],
            &["HTTP/1.1 200 OK\r\n\r", "\nSSH-", "2.0-first"],
            &["HTTP/1.1 200 OK\r", "\n\r\nSSH-2.0-first"],
            &[&long, "SSH-2.0-first"],
        ] {
            let (_, res, rest) = answered(&proxy(None), parts, true).await;
            assert_eq!(res, Ok(()), "{parts:?}");
            assert_eq!(rest, b"SSH-2.0-first", "{parts:?}");
        }
    }

    #[tokio::test]
    async fn anything_but_a_complete_success_is_a_refusal() {
        let long = format!("HTTP/1.1 200 OK\r\nX: {}\r\n\r\n", "y".repeat(8200));
        for answer in [
            "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n",
            "HTTP/1.1 302 Found\r\nLocation: http://login.test/\r\n\r\n",
            "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n\r\n",
            "HTTP/2 200 OK\r\n\r\n",
            "HTTP/1.2 200 OK\r\n\r\n",
            "http/1.1 200 OK\r\n\r\n",
            "HTTP/1.1  200 OK\r\n\r\n",
            "HTTP/1.1 2000 OK\r\n\r\n",
            "HTTP/1.1 20\r\n\r\n",
            "HTTP/1.1 \r\n\r\n",
            "\r\n\r\n",
            "SSH-2.0-OpenSSH_9.6\r\n\r\n",
            "HTTP/1.1 200 OK\n\n",
            // The end of these heads is the upstream's.
            "HTTP/1.1 200 OK\n\nready\r\n\r\n",
            "HTTP/1.1 200 OK\r\nVia: x\n\nready\r\n\r\n",
            "HTTP/1.1 200 OK\r\n",
            "",
            &long,
        ] {
            let (_, res, _) = answered(&proxy(None), &[answer], true).await;
            assert_eq!(res, Err(ConnectFailure::Proxy), "{answer:?}");
        }
    }

    /// The caller's time limit ends it, and until then it waits instead of looking again and again.
    #[tokio::test]
    async fn half_an_answer_costs_no_work() {
        let used = || {
            let all = std::fs::read_to_string("/proc/thread-self/schedstat").unwrap();
            Duration::from_nanos(all.split(' ').next().unwrap().parse().unwrap())
        };
        let (before, start) = (used(), Instant::now());
        let (_, res, _) = answered(&proxy(None), &["HTTP/1.1 200 OK\r\n"], false).await;
        assert_eq!(res, Err(ConnectFailure::Connect));
        assert!(start.elapsed() >= Duration::from_millis(500));
        assert!(used() - before < Duration::from_millis(250));
    }

    #[test]
    fn a_proxy_may_be_inside_but_never_where_credentials_are_handed_out() {
        let may = |ip: &str| may_be_at(ip.parse().unwrap());
        for ip in [
            "10.1.2.3",
            "127.0.0.1",
            "::1",
            "100.64.0.9",
            "fd00:1::1",
            "1.1.1.1",
            "2606:4700::1",
        ] {
            assert!(may(ip), "{ip}");
        }
        for ip in [
            "169.254.169.254",
            "169.254.0.3",
            "::ffff:169.254.169.254",
            "::ffff:169.254.0.3",
            "100.100.100.200",
            "168.63.129.16",
            "fe80::1",
            "fd00:ec2::254",
            "64:ff9b::a9fe:a9fe",
        ] {
            assert!(!may(ip), "{ip}");
        }
    }
}
