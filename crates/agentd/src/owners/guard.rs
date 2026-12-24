//! In front of the services of an owner's socket: a request is counted before its message is
//! read, and until the last byte of its reply was sent (R-036 design §3.6).

use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use http_body::Frame;
use tonic::body::{BoxBody, boxed};
use tonic::codegen::{Body, BoxFuture, Bytes, Service, http};
use tonic::server::NamedService;

use crate::service::{AgentdService, Slot};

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
        Box::pin(async move { Ok(reply.await?.map(|body| boxed(Counted { body, slot }))) })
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
