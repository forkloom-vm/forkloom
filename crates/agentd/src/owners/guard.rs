//! In front of the services of an owner's socket: a request is counted before its message is
//! read, and until the last byte of its reply was sent (R-036 design §3.6).

#![allow(clippy::result_large_err)] // `tonic::Status`, as in `service`

use std::collections::VecDeque;
use std::convert::Infallible;
use std::future::poll_fn;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use http_body::Frame;
use tonic::body::{BoxBody, boxed};
use tonic::codegen::{Body, BoxFuture, Bytes, Service, http};
use tonic::server::NamedService;

use crate::service::{AgentdService, ExportPermit, Slot};

/// How long the reply of an `ExportPatch` waits for its reader. Every owner needs the one permit
/// that goes with it.
const EXPORT_READ_TIMEOUT: Duration = Duration::from_secs(60);
/// What of such a reply is handed out at a time, and then out of reach.
const EXPORT_PIECE: usize = 64 * 1024;

#[derive(Clone)]
pub(super) struct Guarded<N> {
    service: AgentdService,
    serve: fn(AgentdService) -> N,
}

impl<N> Guarded<N> {
    pub(super) fn new(service: AgentdService, serve: fn(AgentdService) -> N) -> Self {
        Self { service, serve }
    }
}

impl<N: NamedService> NamedService for Guarded<N> {
    const NAME: &'static str = N::NAME;
}

impl<N> Service<http::Request<BoxBody>> for Guarded<N>
where
    N: Service<http::Request<BoxBody>, Response = http::Response<BoxBody>, Error = Infallible>,
    N::Future: Send + 'static,
{
    type Response = http::Response<BoxBody>;
    type Error = Infallible;
    type Future = BoxFuture<Self::Response, Infallible>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        // As the generated services.
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<BoxBody>) -> Self::Future {
        let service = match self.service.admit() {
            Ok(s) => s,
            Err(status) => return Box::pin(async move { Ok(status.into_http()) }),
        };
        let slot = service.slot();
        let reply = (self.serve)(service).call(req);
        Box::pin(async move {
            let (mut head, mut body) = reply.await?.into_parts();
            if let Some(permit) = head.extensions.remove::<ExportPermit>() {
                body = lend(body, permit, EXPORT_READ_TIMEOUT).await;
            }
            Ok(http::Response::from_parts(
                head,
                boxed(Counted { body, slot }),
            ))
        })
    }
}

/// A reply whose bytes carry the slot of their request: the HTTP/2 layer may still queue them
/// for a client that does not read when the body itself is long gone.
struct Counted {
    body: BoxBody,
    slot: Option<Arc<Slot>>,
}

impl Body for Counted {
    type Data = Bytes;
    type Error = tonic::Status;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, tonic::Status>>> {
        let frame = ready!(Pin::new(&mut self.body).poll_frame(cx));
        let slot = &self.slot;
        Poll::Ready(frame.map(|f| {
            f.map(|f| {
                f.map_data(|data| {
                    Bytes::from_owner(Carrier {
                        data,
                        _slot: slot.clone(),
                    })
                })
            })
        }))
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
}

struct Carrier {
    data: Bytes,
    _slot: Option<Arc<Slot>>,
}

impl AsRef<[u8]> for Carrier {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

/// `body` with `permit`, both given up after `timeout` even if nobody reads it.
async fn lend(mut body: BoxBody, permit: ExportPermit, timeout: Duration) -> BoxBody {
    // Encoded here, so that the message it is made from is freed. An error is the last frame.
    let mut frames = VecDeque::new();
    while let Some(f) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
        let last = f.is_err();
        frames.push_back(f);
        if last {
            break;
        }
    }
    let loan = Arc::new(Mutex::new(Some(Loan {
        frames,
        _permit: permit,
    })));
    let late = Arc::downgrade(&loan);
    tokio::spawn(async move {
        tokio::time::sleep(timeout).await;
        if let Some(loan) = late.upgrade() {
            loan.lock().unwrap_or_else(PoisonError::into_inner).take();
        }
    });
    boxed(Lent(loan))
}

struct Loan {
    frames: VecDeque<Result<Frame<Bytes>, tonic::Status>>,
    _permit: ExportPermit,
}

struct Lent(Arc<Mutex<Option<Loan>>>);

impl Body for Lent {
    type Data = Bytes;
    type Error = tonic::Status;

    fn poll_frame(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, tonic::Status>>> {
        let mut loan = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(Loan { frames, .. }) = &mut *loan else {
            return Poll::Ready(Some(Err(tonic::Status::deadline_exceeded(
                "the patch was not read in time",
            ))));
        };
        if let Some(Ok(f)) = frames.front_mut()
            && let Some(data) = f.data_mut()
            && data.len() > EXPORT_PIECE
        {
            // Copied: a slice would keep all of it in memory for as long as it is queued.
            let piece = Bytes::copy_from_slice(&data.split_to(EXPORT_PIECE));
            return Poll::Ready(Some(Ok(Frame::data(piece))));
        }
        Poll::Ready(
            frames
                .pop_front()
                .map(|f| f.map(|f| f.map_data(|d| Bytes::copy_from_slice(&d)))),
        )
    }
}

#[cfg(test)]
mod tests {
    use tokio::sync::Semaphore;

    use super::*;

    async fn next(b: &mut BoxBody) -> Option<Result<Frame<Bytes>, tonic::Status>> {
        poll_fn(|cx| Pin::new(&mut *b).poll_frame(cx)).await
    }

    async fn lent(data: &[u8], timeout: Duration) -> (BoxBody, Arc<Semaphore>) {
        let permits = Arc::new(Semaphore::new(1));
        let permit = permits.clone().try_acquire_owned().unwrap();
        let body = http_body_util::Full::new(Bytes::copy_from_slice(data));
        let body = lend(boxed(body), ExportPermit::new(permit), timeout).await;
        (body, permits)
    }

    #[tokio::test]
    async fn a_lent_reply_arrives_whole_and_then_gives_the_permit_back() {
        let data: Vec<u8> = (0..EXPORT_PIECE * 2 + 5).map(|i| i as u8).collect();
        let (mut body, permits) = lent(&data, Duration::from_secs(60)).await;
        let mut got = Vec::new();
        while let Some(f) = next(&mut body).await {
            let piece = f.unwrap().into_data().unwrap();
            assert!(piece.len() <= EXPORT_PIECE);
            got.extend_from_slice(&piece);
        }
        assert_eq!(got, data);
        drop(body);
        assert_eq!(permits.available_permits(), 1);
    }

    #[tokio::test]
    async fn an_error_in_a_lent_reply_is_passed_on() {
        let permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
        let frames = [
            Ok(Frame::data(Bytes::from_static(b"x"))),
            Err(tonic::Status::data_loss("why")),
        ];
        let body = boxed(http_body_util::StreamBody::new(tokio_stream::iter(frames)));
        let mut body = lend(body, ExportPermit::new(permit), Duration::from_secs(60)).await;
        next(&mut body).await.unwrap().unwrap();
        let e = next(&mut body).await.unwrap().unwrap_err();
        assert_eq!((e.code(), e.message()), (tonic::Code::DataLoss, "why"));
        assert!(next(&mut body).await.is_none());
    }

    #[tokio::test]
    async fn a_reply_nobody_reads_does_not_keep_the_permit() {
        let (mut body, permits) = lent(&[1; EXPORT_PIECE * 2], Duration::from_millis(50)).await;
        next(&mut body).await.unwrap().unwrap();
        assert_eq!(permits.available_permits(), 0);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(permits.available_permits(), 1);
        let e = next(&mut body).await.unwrap().unwrap_err();
        assert_eq!(e.code(), tonic::Code::DeadlineExceeded);
    }
}
