//! Finds the server name in a TLS ClientHello (R-030 design, section 6.2). It reads nothing else
//! of the handshake and changes nothing: the bytes go to the upstream as they came.
//!
//! A client may split the message over many records and a record over many packets. Records are
//! never joined into a copy; [`Bytes`] steps over their headers instead.

use crate::policy::dns_name;

/// Longest ClientHello, record headers included.
pub const MAX_CLIENT_HELLO: usize = 16 * 1024;

const RECORD_HEADER: usize = 5;
const HANDSHAKE_HEADER: usize = 4;
const HANDSHAKE: u8 = 22;
const CLIENT_HELLO: u8 = 1;
const SERVER_NAME: u16 = 0;
const ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;

/// Why a connection's first bytes do not lead to an upstream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelloError {
    /// No well-formed ClientHello.
    Malformed,
    /// Longer than [`MAX_CLIENT_HELLO`].
    TooLong,
    NoName,
    /// Several names, or one that is no DNS name.
    BadName,
    /// Encrypted ClientHello: the name that can be read may not be the one that counts.
    Encrypted,
}

/// Follows the records of one ClientHello as they arrive.
#[derive(Debug, Default)]
pub struct ClientHello {
    /// Where the first record starts that has not arrived completely.
    next: usize,
    /// Handshake bytes before that.
    got: usize,
}

impl ClientHello {
    /// Look at `raw`, everything received so far. The canonical server name once the message is
    /// complete, `None` while it is not. `raw` may go on after the message.
    pub fn advance(&mut self, raw: &[u8]) -> Result<Option<String>, HelloError> {
        loop {
            let rest = &raw[self.next..];
            // What is wrong already need not wait for the rest.
            if rest.first().is_some_and(|b| *b != HANDSHAKE) || rest.get(1).is_some_and(|b| *b != 3)
            {
                return Err(HelloError::Malformed);
            }
            let Some(header) = rest.first_chunk::<RECORD_HEADER>() else {
                return self.incomplete();
            };
            let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
            if len == 0 {
                return Err(HelloError::Malformed);
            }
            let end = self.next + RECORD_HEADER + len;
            if end > MAX_CLIENT_HELLO {
                return Err(HelloError::TooLong);
            }
            if raw.len() < end {
                return self.incomplete();
            }
            self.next = end;
            self.got += len;
            if self.got < HANDSHAKE_HEADER {
                continue;
            }
            let mut message = Bytes::new(&raw[..end]);
            if message.u8() != Some(CLIENT_HELLO) {
                return Err(HelloError::Malformed);
            }
            let len = message.uint(3).ok_or(HelloError::Malformed)?;
            match self.got.cmp(&(HANDSHAKE_HEADER + len)) {
                std::cmp::Ordering::Less => {}
                std::cmp::Ordering::Equal => return server_name(message, len).map(Some),
                // Nothing may follow a ClientHello in its record.
                std::cmp::Ordering::Greater => return Err(HelloError::Malformed),
            }
        }
    }

    /// A header alone cannot reach the limit in the middle of a record.
    fn incomplete(&self) -> Result<Option<String>, HelloError> {
        if self.next + RECORD_HEADER >= MAX_CLIENT_HELLO {
            return Err(HelloError::TooLong);
        }
        Ok(None)
    }
}

/// The handshake bytes in a run of whole records.
struct Bytes<'a> {
    raw: &'a [u8],
    /// Bytes left in the current record.
    record: usize,
}

impl<'a> Bytes<'a> {
    const fn new(raw: &'a [u8]) -> Self {
        Self { raw, record: 0 }
    }

    /// The next bytes that lie together, `max` at most; `None` at the end.
    fn some(&mut self, max: usize) -> Option<&'a [u8]> {
        if self.record == 0 {
            let (header, rest) = self.raw.split_first_chunk::<RECORD_HEADER>()?;
            self.record = usize::from(u16::from_be_bytes([header[3], header[4]]));
            self.raw = rest;
        }
        let (now, rest) = self.raw.split_at_checked(max.min(self.record))?;
        self.raw = rest;
        self.record -= now.len();
        Some(now)
    }

    fn u8(&mut self) -> Option<u8> {
        self.some(1)?.first().copied()
    }

    /// `n` bytes as a number.
    fn uint(&mut self, n: usize) -> Option<usize> {
        (0..n).try_fold(0, |v, _| Some(v << 8 | usize::from(self.u8()?)))
    }

    fn skip(&mut self, mut n: usize) -> Option<()> {
        while n > 0 {
            n -= self.some(n)?.len();
        }
        Some(())
    }
}

/// The name in the body of a ClientHello, which is `len` bytes long.
fn server_name(mut m: Bytes<'_>, len: usize) -> Result<String, HelloError> {
    let mut name = None;
    let mut encrypted = false;
    // `None` when a length does not fit.
    let mut walk = || -> Option<Result<(), HelloError>> {
        // Version and random.
        let mut left = len.checked_sub(34)?;
        m.skip(34)?;
        // Session id, cipher suites, compression methods.
        for size in [1, 2, 1] {
            left = left.checked_sub(size)?;
            let n = m.uint(size)?;
            left = left.checked_sub(n)?;
            m.skip(n)?;
        }
        if left == 0 {
            return Some(Ok(()));
        }
        left = left.checked_sub(2)?;
        if m.uint(2)? != left {
            return None;
        }
        while left > 0 {
            left = left.checked_sub(4)?;
            let kind = m.uint(2)?;
            let n = m.uint(2)?;
            left = left.checked_sub(n)?;
            if kind == usize::from(SERVER_NAME) {
                if name.is_some() {
                    return Some(Err(HelloError::BadName));
                }
                match host_name(&mut m, n)? {
                    Some(host) => name = Some(host),
                    None => return Some(Err(HelloError::BadName)),
                }
            } else {
                encrypted |= kind == usize::from(ENCRYPTED_CLIENT_HELLO);
                m.skip(n)?;
            }
        }
        Some(Ok(()))
    };
    walk().ok_or(HelloError::Malformed)??;
    if encrypted {
        return Err(HelloError::Encrypted);
    }
    name.ok_or(HelloError::NoName)
}

/// The only name in a `server_name` extension of `len` bytes. `Some(None)` if there is not
/// exactly one, or if it is no DNS name.
fn host_name(m: &mut Bytes<'_>, len: usize) -> Option<Option<String>> {
    // The length of the list, the type of its entry and the length of the name.
    let n = len.checked_sub(5)?;
    if m.uint(2)? != len - 2 {
        return None;
    }
    let is_host = m.u8()? == 0;
    if m.uint(2)? != n || !is_host || n > 253 {
        return Some(None);
    }
    let mut name = Vec::with_capacity(n);
    while name.len() < n {
        name.extend_from_slice(m.some(n - name.len())?);
    }
    // RFC 6066, section 3: without the final dot.
    Some(wire_name(&name).filter(|_| !name.ends_with(b".")))
}

/// The canonical form of a name a guest sent; `None` if no route can have it.
pub(crate) fn wire_name(raw: &[u8]) -> Option<String> {
    let plain = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.');
    let name = raw.iter().all(plain).then_some(raw)?;
    dns_name(std::str::from_utf8(name).ok()?)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rustls::pki_types::ServerName;

    use super::*;

    fn ext(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut e = kind.to_be_bytes().to_vec();
        e.extend((body.len() as u16).to_be_bytes());
        e.extend(body);
        e
    }

    fn sni(names: &[(u8, &[u8])]) -> Vec<u8> {
        let mut list = Vec::new();
        for (kind, name) in names {
            list.push(*kind);
            list.extend((name.len() as u16).to_be_bytes());
            list.extend(*name);
        }
        let mut body = (list.len() as u16).to_be_bytes().to_vec();
        body.extend(list);
        ext(0, &body)
    }

    /// The handshake message with these extensions.
    fn message(exts: &[Vec<u8>]) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend([7; 32]);
        body.extend([2, 9, 9]);
        body.extend([0, 2, 0x13, 1]);
        body.extend([1, 0]);
        let exts = exts.concat();
        body.extend((exts.len() as u16).to_be_bytes());
        body.extend(exts);
        let mut m = (body.len() as u32).to_be_bytes().to_vec();
        m[0] = CLIENT_HELLO;
        m.extend(body);
        m
    }

    fn records(message: &[u8], size: usize) -> Vec<u8> {
        let mut raw = Vec::new();
        for part in message.chunks(size) {
            raw.extend([22, 3, 1]);
            raw.extend((part.len() as u16).to_be_bytes());
            raw.extend(part);
        }
        raw
    }

    fn whole(raw: &[u8]) -> Result<Option<String>, HelloError> {
        ClientHello::default().advance(raw)
    }

    fn name_of(exts: &[Vec<u8>]) -> Result<String, HelloError> {
        whole(&records(&message(exts), 1 << 14)).map(|n| n.expect("complete"))
    }

    #[test]
    fn the_name_is_found_however_the_message_is_split() {
        let m = message(&[
            ext(16, b"\0\x03\x02h2"),
            sni(&[(0, b"Api.Test")]),
            ext(51, &[0; 40]),
        ]);
        for size in [1, 2, 3, 7, 50, 1 << 14] {
            let mut raw = records(&m, size);
            let end = raw.len();
            // What the client sends next is not looked at.
            raw.extend([23, 3, 3, 0, 1, 0]);
            let mut hello = ClientHello::default();
            for n in 0..end {
                assert_eq!(
                    hello.advance(&raw[..n]),
                    Ok(None),
                    "{n} bytes, records of {size}"
                );
            }
            assert_eq!(hello.advance(&raw).unwrap().unwrap(), "api.test");
            assert_eq!(whole(&raw).unwrap().unwrap(), "api.test");
        }
    }

    #[test]
    fn a_name_that_is_not_exactly_one_dns_name_is_refused() {
        let good = || sni(&[(0, b"a.test")]);
        assert_eq!(name_of(&[good()]).unwrap(), "a.test");
        assert_eq!(name_of(&[]), Err(HelloError::NoName));
        assert_eq!(name_of(&[ext(10, &[0; 4])]), Err(HelloError::NoName));
        let long = [b"a.".repeat(126), b"tt".to_vec()].concat();
        for (what, e) in [
            ("twice", vec![good(), good()]),
            ("two names", vec![sni(&[(0, b"a.test"), (0, b"b.test")])]),
            ("another type", vec![sni(&[(1, b"a.test")])]),
            ("empty", vec![sni(&[(0, b"")])]),
            ("an address", vec![sni(&[(0, b"127.0.0.1")])]),
            ("a number", vec![sni(&[(0, b"2130706433")])]),
            ("a final dot", vec![sni(&[(0, b"a.test.")])]),
            ("spaces", vec![sni(&[(0, b" a.test")])]),
            ("a zero", vec![sni(&[(0, b"a.test\0")])]),
            ("not ASCII", vec![sni(&[(0, "ä.test".as_bytes())])]),
            ("too long", vec![sni(&[(0, &long)])]),
        ] {
            assert_eq!(name_of(&e), Err(HelloError::BadName), "{what}");
        }
        for e in [
            vec![good(), ext(ENCRYPTED_CLIENT_HELLO, &[0; 8])],
            vec![ext(ENCRYPTED_CLIENT_HELLO, &[]), good()],
        ] {
            assert_eq!(name_of(&e), Err(HelloError::Encrypted));
        }
    }

    #[test]
    fn lengths_that_do_not_fit_are_refused() {
        let m = message(&[sni(&[(0, b"a.test")])]);
        // Each length field that something follows which depends on it, one too large and one too
        // small.
        let fields = [3, 38, 45, 48, 52, 54, 57];
        for at in fields {
            for by in [1, 255] {
                let mut bad = m.clone();
                bad[at] = bad[at].wrapping_add(by);
                let r = whole(&records(&bad, 1 << 14));
                assert!(!matches!(r, Ok(Some(_))), "byte {at} + {by}: {r:?}");
            }
        }
        assert_eq!(name_of(&[ext(0, &[])]), Err(HelloError::Malformed));
        let mut more = m.clone();
        more.push(0);
        let mut no_exts = message(&[]);
        no_exts.truncate(no_exts.len() - 2);
        no_exts[3] -= 2;
        assert_eq!(whole(&records(&no_exts, 99)), Err(HelloError::NoName));
        for raw in [
            b"G".to_vec(),
            b"SSH-2.0-x\r\n".to_vec(),
            vec![22, 2],
            vec![22, 3, 1, 0, 0],
            records(&more, 1 << 14),
            records(&[2, 0, 0, 1, 0], 99),
        ] {
            assert_eq!(whole(&raw), Err(HelloError::Malformed), "{raw:?}");
        }
    }

    #[test]
    fn the_length_is_limited_with_its_headers() {
        let fill = |n| message(&[sni(&[(0, b"a.test")]), ext(21, &vec![0; n])]);
        let fixed = fill(0).len() + RECORD_HEADER;
        let raw = records(&fill(MAX_CLIENT_HELLO - fixed), 1 << 14);
        assert_eq!(raw.len(), MAX_CLIENT_HELLO);
        assert_eq!(whole(&raw).unwrap().unwrap(), "a.test");
        let raw = records(&fill(MAX_CLIENT_HELLO - fixed + 1), 1 << 14);
        // Known from the header alone.
        assert_eq!(whole(&raw[..RECORD_HEADER]), Err(HelloError::TooLong));
        // With tiny records it is reached between two of them.
        let raw = records(&fill(8000), 1);
        let mut hello = ClientHello::default();
        let first = (0..=MAX_CLIENT_HELLO).find_map(|n| hello.advance(&raw[..n]).err());
        assert_eq!(first, Some(HelloError::TooLong));
    }

    #[test]
    fn random_changes_never_panic() {
        let m = message(&[
            ext(43, &[2, 3, 4]),
            sni(&[(0, b"a.test")]),
            ext(51, &[0; 40]),
        ]);
        let mut seed = 1_u64;
        let mut random = |n: usize| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            (seed >> 33) as usize % n
        };
        for _ in 0..50_000 {
            let mut raw = records(&m, 1 + random(m.len()));
            for _ in 0..1 + random(4) {
                let at = random(raw.len());
                raw[at] = random(256) as u8;
            }
            raw.truncate(random(raw.len() + 1));
            let _ = whole(&raw);
        }
    }

    /// What a real client sends, and what `rustls` reads in it as a server.
    #[test]
    fn it_agrees_with_rustls() {
        let config = crate::client_tls_config(None).unwrap();
        for host in ["api.test", "XN--bcher-kva.example", "a.b.c.d.e.test"] {
            let name = ServerName::try_from(host.to_owned()).unwrap();
            let mut client = rustls::ClientConnection::new(Arc::clone(&config), name).unwrap();
            let mut raw = Vec::new();
            client.write_tls(&mut raw).unwrap();
            for size in [64, 1 << 14] {
                let raw = records(&raw[RECORD_HEADER..], size);
                let mut acceptor = rustls::server::Acceptor::default();
                let mut wire = &raw[..];
                while !wire.is_empty() {
                    acceptor.read_tls(&mut wire).unwrap();
                }
                let accepted = acceptor.accept().unwrap().unwrap();
                let theirs = accepted
                    .client_hello()
                    .server_name()
                    .unwrap()
                    .to_ascii_lowercase();
                assert_eq!(whole(&raw).unwrap().unwrap(), theirs);
            }
        }
        let name = ServerName::try_from("192.0.2.1").unwrap();
        let mut client = rustls::ClientConnection::new(config, name).unwrap();
        let mut raw = Vec::new();
        client.write_tls(&mut raw).unwrap();
        assert_eq!(whole(&raw), Err(HelloError::NoName));
    }
}
