//! Resource guards of the L1 proxy: request rate, request body memory, stalled clients.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, Sleep};

/// Token bucket: `rate` tokens per second, at most `burst` saved up.
#[derive(Debug)]
pub struct TokenBucket {
    rate: f64,
    burst: f64,
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    #[must_use]
    pub fn new(rate: u32, burst: u32) -> Self {
        Self {
            rate: rate.into(),
            burst: burst.into(),
            tokens: burst.into(),
            last: Instant::now(),
        }
    }

    /// Take one token; `false` if there is none.
    pub fn take(&mut self) -> bool {
        let now = Instant::now();
        self.tokens = (self.tokens + (now - self.last).as_secs_f64() * self.rate).min(self.burst);
        self.last = now;
        let ok = self.tokens >= 1.0;
        if ok {
            self.tokens -= 1.0;
        }
        ok
    }
}

/// A growing buffer whose *capacity* is paid for from a budget shared by all requests.
pub(crate) struct BudgetedBuf {
    buf: Vec<u8>,
    permit: Option<OwnedSemaphorePermit>,
    budget: Arc<Semaphore>,
}

impl BudgetedBuf {
    const FIRST: usize = 16 * 1024;

    pub(crate) fn new(budget: Arc<Semaphore>) -> Self {
        Self {
            buf: Vec::new(),
            permit: None,
            budget,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.buf.len()
    }

    /// Append `data`; `false` when the budget is exhausted.
    pub(crate) fn extend(&mut self, data: &[u8]) -> bool {
        let need = self.buf.len() + data.len();
        let cap = self.buf.capacity();
        if need > cap {
            let new_cap = need.max(cap * 2).max(Self::FIRST);
            let Some(more) = u32::try_from(new_cap - cap)
                .ok()
                .and_then(|n| Arc::clone(&self.budget).try_acquire_many_owned(n).ok())
            else {
                return false;
            };
            match &mut self.permit {
                Some(p) => p.merge(more),
                None => self.permit = Some(more),
            }
            self.buf.reserve_exact(new_cap - self.buf.len());
        }
        self.buf.extend_from_slice(data);
        true
    }

    /// The contents; the budget is returned when the last reference to them is dropped.
    pub(crate) fn into_bytes(self) -> Bytes {
        if self.buf.is_empty() {
            return Bytes::new();
        }
        Bytes::from_owner(self)
    }
}

impl AsRef<[u8]> for BudgetedBuf {
    fn as_ref(&self) -> &[u8] {
        &self.buf
    }
}

/// Fails writes that make no progress for `timeout`. hyper has no write timeout of its own, and
/// while a write is stuck it does not poll the response body, so a timer there would not help.
pub(crate) struct StallGuard<S> {
    inner: S,
    timeout: Duration,
    timer: Pin<Box<Sleep>>,
    armed: bool,
}

impl<S> StallGuard<S> {
    pub(crate) fn new(inner: S, timeout: Duration) -> Self {
        Self {
            inner,
            timeout,
            timer: Box::pin(tokio::time::sleep(timeout)),
            armed: false,
        }
    }

    pub(crate) fn into_inner(self) -> S {
        self.inner
    }

    fn watch<T>(&mut self, cx: &mut Context<'_>, res: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if res.is_ready() {
            self.armed = false;
            return res;
        }
        if !self.armed {
            self.armed = true;
            self.timer.as_mut().reset(Instant::now() + self.timeout);
        }
        match self.timer.as_mut().poll(cx) {
            Poll::Ready(()) => Poll::Ready(Err(io::ErrorKind::TimedOut.into())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for StallGuard<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for StallGuard<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.inner).poll_write(cx, buf);
        self.watch(cx, r)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        self.watch(cx, r)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let r = Pin::new(&mut self.inner).poll_flush(cx);
        self.watch(cx, r)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let r = Pin::new(&mut self.inner).poll_shutdown(cx);
        self.watch(cx, r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn token_bucket_allows_the_burst_then_the_rate() {
        tokio::time::pause();
        let mut b = TokenBucket::new(100, 200);
        assert_eq!((0..300).filter(|_| b.take()).count(), 200);
        tokio::time::advance(Duration::from_millis(500)).await;
        assert_eq!((0..300).filter(|_| b.take()).count(), 50);
        tokio::time::advance(Duration::from_secs(60)).await;
        assert_eq!((0..300).filter(|_| b.take()).count(), 200);
    }

    #[test]
    fn body_budget_is_charged_by_capacity_and_returned_with_the_last_reference() {
        let budget = Arc::new(Semaphore::new(64 * 1024));
        let mut a = BudgetedBuf::new(Arc::clone(&budget));
        assert!(a.extend(&[1; 20_000]));
        assert_eq!(budget.available_permits(), 64 * 1024 - 20_000);
        let mut b = BudgetedBuf::new(Arc::clone(&budget));
        assert!(!b.extend(&[2; 60_000]));
        let bytes = a.into_bytes();
        let part = bytes.slice(5..10);
        drop(bytes);
        assert_eq!(budget.available_permits(), 64 * 1024 - 20_000);
        drop(part);
        assert_eq!(budget.available_permits(), 64 * 1024);
    }
}
