//! Answers a World's DNS queries without asking anyone (R-030 design, section 6.1): the names of
//! its TLS and TCP routes lead to its gateway, all others do not exist.

use crate::client_hello::wire_name;

/// Longest query.
pub const MAX_QUERY: usize = 512;

const HEADER: usize = 12;
const NXDOMAIN: u8 = 3;
const TYPE_A: [u8; 2] = [0, 1];
const CLASS_IN: [u8; 2] = [0, 1];
const TTL: u32 = 60;

/// The answer to one query.
#[derive(Debug, PartialEq, Eq)]
pub struct Answer {
    pub message: Vec<u8>,
    /// The name asked for, if it is not allowed; printable.
    pub denied: Option<String>,
}

/// Answer `query` with the `address` of a name, if it has one. `None` for anything but a standard
/// query with one question of class `IN` and a name that is not compressed.
pub fn answer(query: &[u8], address: impl Fn(&str) -> Option<[u8; 4]>) -> Option<Answer> {
    let header = query.first_chunk::<HEADER>()?;
    // A query (not a response) with opcode 0; one question, no answers, no authorities. What the
    // additional section holds, such as EDNS options, does not matter.
    if query.len() > MAX_QUERY || header[2] & 0xf8 != 0 || header[4..10] != [0, 1, 0, 0, 0, 0] {
        return None;
    }
    let (name, end) = question_name(query)?;
    let question = query.get(HEADER..end + 4)?;
    let (kind, class) = question[question.len() - 4..].split_at(2);
    if class != CLASS_IN {
        return None;
    }
    let known = name.as_deref().ok().and_then(address);
    let address = known.filter(|_| kind == TYPE_A);

    let mut m = Vec::with_capacity(HEADER + question.len() + 16);
    m.extend_from_slice(&header[..2]);
    // A response, with the query's "recursion desired". "Recursion available" matters: without
    // it resolvers take an answer that has no records for a referral and ask elsewhere.
    m.push(0x80 | (header[2] & 1));
    m.push(0x80 | if known.is_some() { 0 } else { NXDOMAIN });
    m.extend_from_slice(&[0, 1, 0, u8::from(address.is_some()), 0, 0, 0, 0]);
    m.extend_from_slice(question);
    if let Some(address) = address {
        // The name is the one in the question.
        m.extend_from_slice(&[0xc0, HEADER as u8]);
        m.extend_from_slice(&TYPE_A);
        m.extend_from_slice(&CLASS_IN);
        m.extend_from_slice(&TTL.to_be_bytes());
        m.extend_from_slice(&[0, 4]);
        m.extend_from_slice(&address);
    }
    let denied = known
        .is_none()
        .then(|| name.unwrap_or_else(|printable| printable));
    Some(Answer { message: m, denied })
}

/// The name in the question and where it ends. `Err` with a printable form for one that no
/// route can have.
fn question_name(query: &[u8]) -> Option<(Result<String, String>, usize)> {
    let mut at = HEADER;
    let mut name = Vec::new();
    let mut plain = true;
    loop {
        let label = match *query.get(at)? {
            0 => break,
            n @ 1..=63 => query.get(at + 1..=at + usize::from(n))?,
            // A pointer, or a label type that does not exist.
            _ => return None,
        };
        at += 1 + label.len();
        if !name.is_empty() {
            name.push(b'.');
        }
        // One label `a.b` is not the name `a.b`.
        plain &= !label.contains(&b'.');
        name.extend_from_slice(label);
    }
    at += 1;
    if at - HEADER > 255 {
        return None;
    }
    let printable = || {
        let show = |b: &u8| {
            if b.is_ascii_graphic() {
                char::from(*b)
            } else {
                '?'
            }
        };
        name.iter().map(show).collect()
    };
    let canonical = plain.then(|| wire_name(&name)).flatten();
    Some((canonical.ok_or_else(printable), at))
}

#[cfg(test)]
mod tests {
    use super::*;

    const GW: [u8; 4] = [198, 18, 0, 1];

    fn query(labels: &[&[u8]], kind: u8) -> Vec<u8> {
        let mut q = vec![0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in labels {
            q.push(l.len() as u8);
            q.extend(*l);
        }
        q.extend([0, 0, kind, 0, 1]);
        q
    }

    fn ask(q: &[u8]) -> Option<Answer> {
        answer(q, |n| (n == "a.test").then_some(GW))
    }

    #[test]
    fn an_allowed_name_leads_to_the_gateway_and_has_no_other_records() {
        let q = query(&[b"A", b"tEst"], 1);
        let mut want = vec![0xab, 0xcd, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        want.extend(&q[12..]);
        want.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 18, 0, 1]);
        let a = ask(&q).unwrap();
        assert_eq!((a.message, a.denied), (want, None));
        // AAAA, HTTPS, ANY: the name exists, "recursion available" is set.
        for kind in [28, 65, 255] {
            let q = query(&[b"a", b"test"], kind);
            let mut want = vec![0xab, 0xcd, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0];
            want.extend(&q[12..]);
            let a = ask(&q).unwrap();
            assert_eq!((a.message, a.denied), (want, None), "type {kind}");
        }
    }

    #[test]
    fn other_names_do_not_exist_and_are_reported_in_printable_form() {
        for (labels, shown) in [
            (&[&b"b"[..], b"test"][..], "b.test"),
            (&[b"x", b"a", b"test"], "x.a.test"),
            (&[b"test"], "test"),
            (&[b"a.test"], "a.test"),
            (&[b" a", b"test"], "?a.test"),
            (&[b"a", b"t\n\0\xff"], "a.t???"),
            (&[], ""),
        ] {
            let a = ask(&query(labels, 1)).unwrap();
            assert_eq!(a.message[2..8], [0x81, 0x83, 0, 1, 0, 0], "{shown}");
            assert_eq!(a.denied.as_deref(), Some(shown));
        }
    }

    #[test]
    fn options_are_ignored_and_not_returned() {
        let mut q = query(&[b"a", b"test"], 1);
        let plain = ask(&q);
        q[11] = 1;
        q.extend([0, 0, 41, 4, 0xd0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(ask(&q), plain);
        // "Recursion desired" is the client's.
        q[2] = 0;
        assert_eq!(ask(&q).unwrap().message[2], 0x80);
    }

    #[test]
    fn whatever_is_no_plain_query_gets_no_answer() {
        let good = query(&[b"a", b"test"], 1);
        for n in 0..good.len() {
            assert_eq!(ask(&good[..n]), None, "cut at {n}");
        }
        let with = |at: usize, v: u8| {
            let mut q = good.clone();
            q[at] = v;
            q
        };
        for (what, q) in [
            ("a response", with(2, 0x81)),
            ("another opcode", with(2, 0x28)),
            ("no question", with(5, 0)),
            ("two questions", with(5, 2)),
            ("an answer", with(7, 1)),
            ("an authority", with(9, 1)),
            ("a pointer", with(12, 0xc0)),
            ("a bad label", with(12, 64)),
            ("another class", with(good.len() - 1, 3)),
            ("a long name", query(&[&[b'a'; 63][..]; 4], 1)),
            ("too long", [&good[..], &[0; 512]].concat()),
        ] {
            assert_eq!(ask(&q), None, "{what}");
        }
        assert!(
            ask(&query(
                &[&[b'a'; 63], &[b'a'; 63], &[b'a'; 63], &[b'a'; 61]],
                1
            ))
            .is_some()
        );
    }
}
