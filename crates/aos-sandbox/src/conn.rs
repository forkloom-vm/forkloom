//! The connection to the `aos-guest` of a World, the same for both drivers.

#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::client::{FileOp, FileReply, GuestRpcClient};
use crate::error::SandboxError;

/// How long the guest has for one step of a file operation: to take a frame and to answer it.
const FILE_ROUND: Duration = Duration::from_secs(60);
/// After this the guest gets no more of an upload.
const FILE_WHOLE: Duration = Duration::from_secs(600);
const FILES_NONCE: u64 = 0x464C_4F4F_4D02;

/// A wall-clock deadline shared by the reader and the writer of one connection.
#[derive(Clone, Default)]
pub(crate) struct Deadline(Arc<Mutex<Option<Instant>>>);

impl Deadline {
    pub(crate) fn set(&self, at: Option<Instant>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = at;
    }

    pub(crate) fn get(&self) -> Option<Instant> {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Longest single wait of a cancellable operation before it checks its cancel flag and
/// overall deadline again (R-020 design D16).
pub(crate) const CANCEL_SLICE: Duration = Duration::from_millis(250);

/// The error a cancelled operation returns. Not `Interrupted`, which `read_exact`,
/// `io::copy` and [`DeadlineStream::io`] retry.
pub(crate) fn cancelled() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "cancelled")
}

/// A `UnixStream` whose reads and writes all end at its [`Deadline`] (R-013-N2): before
/// each one the socket timeout is set to the time left, so a peer that dribbles bytes
/// cannot stretch the wait. An expired deadline is `TimedOut`; `EINTR` is retried. With a
/// cancel flag, each wait lasts at most [`CANCEL_SLICE`]; a slice that ends without data is
/// retried here (never returned) after checking the flag, and a set flag ends the operation
/// with [`cancelled`].
pub(crate) struct DeadlineStream {
    pub(crate) sock: UnixStream,
    pub(crate) deadline: Deadline,
    pub(crate) cancel: Option<Arc<AtomicBool>>,
}

impl DeadlineStream {
    fn io<T>(
        &mut self,
        read: bool,
        mut op: impl FnMut(&mut UnixStream) -> io::Result<T>,
    ) -> io::Result<T> {
        let timed_out = || io::Error::new(io::ErrorKind::TimedOut, "the deadline passed");
        loop {
            if self
                .cancel
                .as_ref()
                .is_some_and(|c| c.load(Ordering::SeqCst))
            {
                return Err(cancelled());
            }
            let left = match self.deadline.get() {
                None => None,
                Some(at) => {
                    let left = at.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return Err(timed_out());
                    }
                    Some(left)
                }
            };
            let wait = match (&self.cancel, left) {
                (None, left) => left,
                (Some(_), left) => Some(left.map_or(CANCEL_SLICE, |l| l.min(CANCEL_SLICE))),
            };
            if read {
                self.sock.set_read_timeout(wait)?;
            } else {
                self.sock.set_write_timeout(wait)?;
            }
            match op(&mut self.sock) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    // Nothing was transferred: a slice ended (check again) or, without a
                    // flag, the deadline passed.
                    if self.cancel.is_none() {
                        return Err(timed_out());
                    }
                }
                r => return r,
            }
        }
    }
}

impl io::Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.io(true, |s| s.read(buf))
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.io(false, |s| s.write(buf))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.sock.flush()
    }
}

/// The connection to `aos-guest`; every call on `client` ends at `deadline`.
pub(crate) struct GuestConn {
    pub(crate) client: GuestRpcClient<DeadlineStream, DeadlineStream>,
    pub(crate) sock: UnixStream,
    pub(crate) deadline: Deadline,
    /// The guest said that it has file operations. Its connection would end if it had not and
    /// was asked for one.
    has_files: bool,
}

impl GuestConn {
    /// A connection whose every wait also ends once `cancel` is set.
    pub(crate) fn with_cancel(
        sock: UnixStream,
        cancel: Option<&Arc<AtomicBool>>,
    ) -> io::Result<Self> {
        let deadline = Deadline::default();
        let stream = |s: UnixStream| DeadlineStream {
            sock: s,
            deadline: deadline.clone(),
            cancel: cancel.cloned(),
        };
        let client = GuestRpcClient::new(stream(sock.try_clone()?), stream(sock.try_clone()?));
        Ok(Self {
            client,
            sock,
            deadline,
            has_files: false,
        })
    }

    /// Run `f` with every read and write ending by `at` (none: no limit).
    pub(crate) fn until<T>(
        &mut self,
        at: Option<Instant>,
        f: impl FnOnce(&mut GuestRpcClient<DeadlineStream, DeadlineStream>) -> T,
    ) -> T {
        self.deadline.set(at);
        let r = f(&mut self.client);
        self.deadline.set(None);
        r
    }

    /// Run `op`, each step of it within a time of its own.
    pub(crate) fn files(&mut self, op: FileOp<'_>) -> Result<FileReply, SandboxError> {
        self.files_within(op, FILE_ROUND, FILE_WHOLE)
    }

    fn files_within(
        &mut self,
        op: FileOp<'_>,
        round: Duration,
        whole: Duration,
    ) -> Result<FileReply, SandboxError> {
        if !self.has_files {
            let at = Instant::now() + round;
            let pong = self.until(Some(at), |c| c.ping(FILES_NONCE))?;
            if pong.features < 1 {
                return Err(SandboxError::UnsupportedPlatform(
                    "the aos-guest of this world is older than the file operations",
                ));
            }
            self.has_files = true;
        }
        let until = (Instant::now() + whole, whole);
        let deadline = self.deadline.clone();
        let r = self.client.file_op(op, until, &mut || {
            deadline.set(Some(Instant::now() + round))
        });
        self.deadline.set(None);
        r
    }
}

#[cfg(test)]
#[path = "conn_tests.rs"]
mod tests;
