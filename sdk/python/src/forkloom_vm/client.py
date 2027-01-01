"""Thin synchronous gRPC client for Forkloom (`SystemService`, `FrameService`, `WorldService`)."""

from __future__ import annotations

import os
import time
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from typing import BinaryIO

import grpc

from ._proto.forkloom.v1 import runtime_pb2 as pb
from ._proto.forkloom.v1 import runtime_pb2_grpc as pb_grpc
from .errors import (
    ForkloomError,
    NotNegotiatedError,
    VersionSkewError,
    decode_grpc_error,
)
from .types import (
    CLIENT_VERSION,
    DEFAULT_CLIENT_NAME,
    SUPPORTED_API_MAJOR,
    FencingTokenInput,
    FrameChange,
    FrameChanges,
    fencing_token as make_fencing_token,
    normalize_target,
)

TarPayload = bytes | bytearray | memoryview | BinaryIO | Iterable[bytes]

DEFAULT_IMPORT_CHUNK_SIZE: int = 64 * 1024
#: What `read_file` takes in at most, and `list_directory`. The World decides how much there is.
DEFAULT_MAX_READ_BYTES: int = 64 * 1024 * 1024
DEFAULT_MAX_ENTRIES: int = 100_000
READ_ATTEMPTS = 3


def _iter_tar_chunks(payload: TarPayload, chunk_size: int) -> Iterator[bytes]:
    if chunk_size <= 0:
        raise ValueError("chunk_size must be > 0")

    if isinstance(payload, (bytes, bytearray, memoryview)):
        view = memoryview(payload)
        for offset in range(0, len(view), chunk_size):
            yield bytes(view[offset : offset + chunk_size])
        return

    read_fn = getattr(payload, "read", None)
    if callable(read_fn):
        while True:
            chunk = read_fn(chunk_size)
            if not chunk:
                break
            if isinstance(chunk, (bytearray, memoryview)):
                chunk = bytes(chunk)
            yield chunk
        return

    for chunk in payload:  # type: ignore[union-attr]
        if not chunk:
            continue
        if isinstance(chunk, (bytearray, memoryview)):
            chunk = bytes(chunk)
        if len(chunk) <= chunk_size:
            yield chunk
        else:
            view = memoryview(chunk)
            for offset in range(0, len(view), chunk_size):
                yield bytes(view[offset : offset + chunk_size])


class ForkloomClient:
    """Thin gRPC client for `agentd`'s `forkloom.v1` services over Unix Domain Socket.

    By default, connects to ``$FORKLOOM_SOCKET`` or ``unix:///run/forkloom/agentd.sock``
    and performs the mandatory `SystemService.NegotiateVersion` handshake verifying
    ``api_major == 1`` before issuing stateful RPCs.
    """

    def __init__(
        self,
        target: str | os.PathLike[str] | None = None,
        *,
        client_name: str = DEFAULT_CLIENT_NAME,
        client_version: str = CLIENT_VERSION,
        timeout: float | None = None,
        auto_negotiate: bool = True,
        channel: grpc.Channel | None = None,
        channel_options: Sequence[tuple[str, object]] | None = None,
    ) -> None:
        self.target: str = normalize_target(target)
        self.client_name: str = client_name
        self.client_version: str = client_version
        self.default_timeout: float | None = timeout
        self._auto_negotiate: bool = auto_negotiate
        self._owns_channel: bool = channel is None

        # When communicating over Unix Domain Sockets, HTTP/2 RFC 7540 strictly requires a valid
        # :authority pseudo-header without slashes. grpcio otherwise derives an invalid authority
        # from the socket path (e.g. `path%2Fto%2Fagentd.sock`), causing tonic/hyper to reject the
        # stream with PROTOCOL_ERROR (RST_STREAM). We set default_authority to 'localhost' for UDS.
        opts: dict[str, object] = {}
        if self.target.startswith(("unix:", "unix://")):
            opts["grpc.default_authority"] = "localhost"
        if channel_options:
            for k, v in channel_options:
                opts[k] = v

        self._channel: grpc.Channel = (
            channel
            if channel is not None
            else grpc.insecure_channel(
                self.target,
                options=list(opts.items()) if opts else None,
            )
        )
        self._system = pb_grpc.SystemServiceStub(self._channel)
        self._frames = pb_grpc.FrameServiceStub(self._channel)
        self._worlds = pb_grpc.WorldServiceStub(self._channel)
        self._server_info: pb.NegotiateVersionResponse | None = None

    @classmethod
    def connect(
        cls,
        target: str | os.PathLike[str] | None = None,
        *,
        client_name: str = DEFAULT_CLIENT_NAME,
        client_version: str = CLIENT_VERSION,
        timeout: float | None = None,
        auto_negotiate: bool = True,
        channel: grpc.Channel | None = None,
        channel_options: Sequence[tuple[str, object]] | None = None,
    ) -> ForkloomClient:
        """Create a client and immediately execute the mandatory `NegotiateVersion` handshake."""
        client = cls(
            target,
            client_name=client_name,
            client_version=client_version,
            timeout=timeout,
            auto_negotiate=auto_negotiate,
            channel=channel,
            channel_options=channel_options,
        )
        try:
            client.negotiate_version(timeout=timeout)
        except Exception:
            client.close()
            raise
        return client

    @property
    def server_info(self) -> pb.NegotiateVersionResponse | None:
        """Cached `NegotiateVersionResponse` from the last successful handshake."""
        return self._server_info

    def close(self) -> None:
        """Close the underlying gRPC channel if owned by this client."""
        if self._owns_channel:
            self._channel.close()

    def __enter__(self) -> ForkloomClient:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def _effective_timeout(self, timeout: float | None) -> float | None:
        return self.default_timeout if timeout is None else timeout

    def _ensure_negotiated(self, timeout: float | None = None) -> None:
        if self._server_info is not None:
            return
        if self._auto_negotiate:
            self.negotiate_version(timeout=timeout)
            return
        raise NotNegotiatedError(
            "negotiate_version() must succeed before issuing stateful Forkloom RPCs"
        )

    # =========================================================================
    # SystemService (1 RPC)
    # =========================================================================

    def negotiate_version(
        self,
        *,
        client_name: str | None = None,
        client_version: str | None = None,
        supported_api_major: int = SUPPORTED_API_MAJOR,
        timeout: float | None = None,
    ) -> pb.NegotiateVersionResponse:
        """Perform `SystemService.NegotiateVersion` and enforce ``api_major == 1``."""
        req = pb.NegotiateVersionRequest(
            client_name=client_name or self.client_name,
            client_version=client_version or self.client_version,
            supported_api_major=supported_api_major,
        )
        try:
            resp = self._system.NegotiateVersion(
                req,
                timeout=self._effective_timeout(timeout),
            )
        except grpc.RpcError as exc:
            err = decode_grpc_error(exc)
            if exc.code() == grpc.StatusCode.FAILED_PRECONDITION and (
                "api_major" in err.message.lower()
                or "version" in err.message.lower()
            ):
                raise VersionSkewError(
                    err.message,
                    supported_api_major=supported_api_major,
                    grpc_code=err.grpc_code,
                    detail=err.detail,
                    cause=exc,
                ) from exc
            raise err from exc

        if resp.api_major != SUPPORTED_API_MAJOR:
            raise VersionSkewError(
                f"Incompatible Forkloom daemon API major version: daemon serves "
                f"v{resp.api_major}.{resp.api_minor} (daemon_version={resp.daemon_version!r}), "
                f"client requires api_major == {SUPPORTED_API_MAJOR}",
                daemon_api_major=int(resp.api_major),
                supported_api_major=SUPPORTED_API_MAJOR,
                daemon_version=resp.daemon_version,
            )

        self._server_info = resp
        return resp

    def get_pool_status(self, *, timeout: float | None = None) -> pb.GetPoolStatusResponse:
        """How full the daemon's storage pool is (`SystemService.GetPoolStatus`).

        Needs a daemon with api_minor >= 10.
        """
        self._ensure_negotiated(timeout=timeout)
        try:
            return self._system.GetPoolStatus(
                pb.GetPoolStatusRequest(), timeout=self._effective_timeout(timeout)
            )
        except grpc.RpcError as exc:
            raise decode_grpc_error(exc) from exc

    # =========================================================================
    # FrameService (9 RPCs)
    # =========================================================================

    def import_tar(
        self,
        owner: str,
        tar_data: TarPayload,
        *,
        durability: int = pb.FRAME_DURABILITY_DURABLE,
        parent_frame_id: str = "",
        labels: Mapping[str, str] | None = None,
        pin: pb.PinSpec | None = None,
        timeline_name: str = "",
        expected_old_timeline_head: str = "",
        idempotency_key: pb.IdempotencyKey | None = None,
        chunk_size: int = DEFAULT_IMPORT_CHUNK_SIZE,
        timeout: float | None = None,
    ) -> pb.ImportTarResponse:
        """Stream a tar archive into a new immutable Frame (`FrameService.ImportTar`)."""
        self._ensure_negotiated(timeout=timeout)
        header = pb.ImportTarHeader(
            owner=owner,
            durability=durability,
            parent_frame_id=parent_frame_id,
            labels=dict(labels) if labels else None,
            pin=pin,
            timeline_name=timeline_name,
            expected_old_timeline_head=expected_old_timeline_head,
            idempotency_key=idempotency_key,
        )

        def _request_stream() -> Iterator[pb.ImportTarRequest]:
            yield pb.ImportTarRequest(header=header)
            for chunk in _iter_tar_chunks(tar_data, chunk_size):
                yield pb.ImportTarRequest(data=chunk)

        try:
            return self._frames.ImportTar(
                _request_stream(),
                timeout=self._effective_timeout(timeout),
            )
        except grpc.RpcError as exc:
            raise decode_grpc_error(exc) from exc

    def import_oci(
        self,
        owner: str,
        archive: TarPayload,
        *,
        platform: str = "",
        labels: Mapping[str, str] | None = None,
        pin: pb.PinSpec | None = None,
        timeline_name: str = "",
        expected_old_timeline_head: str = "",
        idempotency_key: pb.IdempotencyKey | None = None,
        chunk_size: int = DEFAULT_IMPORT_CHUNK_SIZE,
        timeout: float | None = None,
    ) -> pb.ImportOciResponse:
        """Stream an OCI image-layout tar into a new immutable Frame (`FrameService.ImportOci`).

        ``archive`` is a tar of an OCI layout, for example the output of
        ``skopeo copy docker://alpine:3.20 oci-archive:alpine.tar``. ``platform`` is
        ``os/arch[/variant]``; empty selects linux on the daemon's architecture. The response
        carries the image config (env, entrypoint, cmd, working dir, user) for the caller to
        apply; Exec runs commands as root regardless of ``user``.
        """
        self._ensure_negotiated(timeout=timeout)
        header = pb.ImportOciHeader(
            owner=owner,
            durability=pb.FRAME_DURABILITY_DURABLE,
            labels=dict(labels) if labels else None,
            pin=pin,
            timeline_name=timeline_name,
            expected_old_timeline_head=expected_old_timeline_head,
            idempotency_key=idempotency_key,
            platform=platform,
        )

        def _request_stream() -> Iterator[pb.ImportOciRequest]:
            yield pb.ImportOciRequest(header=header)
            for chunk in _iter_tar_chunks(archive, chunk_size):
                yield pb.ImportOciRequest(data=chunk)

        try:
            return self._frames.ImportOci(
                _request_stream(),
                timeout=self._effective_timeout(timeout),
            )
        except grpc.RpcError as exc:
            raise decode_grpc_error(exc) from exc

    def materialize_block(
        self,
        owner: str,
        frame_id: str,
        *,
        disk_size_mib: int = 0,
        labels: Mapping[str, str] | None = None,
        pin: pb.PinSpec | None = None,
        timeline_name: str = "",
        expected_old_timeline_head: str = "",
        idempotency_key: pb.IdempotencyKey | None = None,
        timeout: float | None = None,
    ) -> pb.MaterializeBlockResponse:
        """Build a sealed ext4 disk image of a committed tree Frame (`FrameService.MaterializeBlock`).

        The result is a new Frame whose parent is ``frame_id``, for Firecracker worlds.
        ``disk_size_mib`` is the sparse image size; 0 lets the daemon choose (8192).
        Needs API minor 2.
        """
        self._ensure_negotiated(timeout=timeout)
        req = pb.MaterializeBlockRequest(
            owner=owner,
            frame_id=frame_id,
            disk_size_mib=disk_size_mib,
            labels=dict(labels) if labels else None,
            pin=pin,
            timeline_name=timeline_name,
            expected_old_timeline_head=expected_old_timeline_head,
            idempotency_key=idempotency_key,
        )
        try:
            return self._frames.MaterializeBlock(req, timeout=self._effective_timeout(timeout))
        except grpc.RpcError as exc:
            raise decode_grpc_error(exc) from exc

    def get_frame(
        self,
        frame_id: str,
        *,
        timeout: float | None = None,
    ) -> pb.GetFrameResponse:
        """Fetch metadata and holds for a Frame (`FrameService.GetFrame`)."""
        self._ensure_negotiated(timeout=timeout)
        req = pb.GetFrameRequest(frame_id=frame_id)
        try:
            return self._frames.GetFrame(req, timeout=self._effective_timeout(timeout))
        except grpc.RpcError as exc:
            raise decode_grpc_error(exc) from exc

    def list_frames(
        self,
        *,
        owner: str = "",
        label_selector: Mapping[str, str] | None = None,
        include_non_committed: bool = False,
        timeout: float | None = None,
    ) -> pb.ListFramesResponse:
        """List frames filtered by owner/labels (`FrameService.ListFrames`)."""
        self._ensure_negotiated(timeout=timeout)
        req = pb.ListFramesRequest(
            owner=owner,
            label_selector=dict(label_selector) if label_selector else None,
            include_non_committed=include_non_committed,
        )
        try:
            return self._frames.ListFrames(req, timeout=self._effective_timeout(timeout))
        except grpc.RpcError as exc:
            raise decode_grpc_error(exc) from exc

    def pin_frame(
        self,
        frame_id: str,
        pin: pb.PinSpec,
        *,
        timeout: float | None = None,
    ) -> pb.PinFrameResponse:
        """Attach a GC-preventing pin lease to a Frame (`FrameService.PinFrame`)."""
        self._ensure_negotiated(timeout=timeout)
        req = pb.PinFrameRequest(frame_id=frame_id, pin=pin)
        try:
            return self._frames.PinFrame(req, timeout=self._effective_timeout(timeout))
        except grpc.RpcError as exc:
            raise decode_grpc_error(exc) from exc

    def renew_pin(
        self,
        frame_id: str,
        pin_id: str,
        owner: str,
        *,
        timeout: float | None = None,
    ) -> pb.RenewPinResponse:
        """Renew an existing pin lease (`FrameService.RenewPin`)."""
        self._ensure_negotiated(timeout=timeout)
        req = pb.RenewPinRequest(frame_id=frame_id, pin_id=pin_id, owner=owner)
        try:
            return self._frames.RenewPin(req, timeout=self._effective_timeout(timeout))
        except grpc.RpcError as exc:
            raise decode_grpc_error(exc) from exc

    def delete_frame(
        self,
        frame_id: str,
        owner: str,
        *,
        idempotency_key: pb.IdempotencyKey | None = None,
        timeout: float | None = None,
    ) -> pb.DeleteFrameResponse:
        """Delete or defer-reclaim a Frame (`FrameService.DeleteFrame`)."""
        self._ensure_negotiated(timeout=timeout)
        req = pb.DeleteFrameRequest(
            frame_id=frame_id,
            owner=owner,
            idempotency_key=idempotency_key,
        )
        try:
            return self._frames.DeleteFrame(req, timeout=self._effective_timeout(timeout))
        except grpc.RpcError as exc:
            raise decode_grpc_error(exc) from exc

    def advance_timeline(
        self,
        timeline: str,
        owner: str,
        new_head_frame_id: str,
        *,
        expected_old_frame_id: str = "",
        idempotency_key: pb.IdempotencyKey | None = None,
        timeout: float | None = None,
    ) -> pb.AdvanceTimelineResponse:
        """CAS-advance a Timeline head to a Durable Frame (`FrameService.AdvanceTimeline`)."""
        self._ensure_negotiated(timeout=timeout)
        req = pb.AdvanceTimelineRequest(
            timeline=timeline,
            owner=owner,
            expected_old_frame_id=expected_old_frame_id,
            new_head_frame_id=new_head_frame_id,
            idempotency_key=idempotency_key,
        )
        try:
            return self._frames.AdvanceTimeline(
                req, timeout=self._effective_timeout(timeout)
            )
        except grpc.RpcError as exc:
            raise decode_grpc_error(exc) from exc

    def delete_timeline(
        self,
        timeline: str,
        owner: str,
        *,
        idempotency_key: pb.IdempotencyKey | None = None,
        timeout: float | None = None,
    ) -> pb.DeleteTimelineResponse:
        """Delete a Timeline and release its head hold (`FrameService.DeleteTimeline`)."""
        self._ensure_negotiated(timeout=timeout)
        req = pb.DeleteTimelineRequest(
            timeline=timeline,
            owner=owner,
            idempotency_key=idempotency_key,
        )
        try:
            return self._frames.DeleteTimeline(
                req, timeout=self._effective_timeout(timeout)
            )
        except grpc.RpcError as exc:
            raise decode_grpc_error(exc) from exc

    def export_patch(
        self,
        target_frame_id: str,
        owner: str,
        *,
        base_frame_id: str = "",
        timeout: float | None = None,
    ) -> pb.ExportPatchResponse:
        """Export a validated unified diff patch between two Frames (`FrameService.ExportPatch`)."""
        self._ensure_negotiated(timeout=timeout)
        req = pb.ExportPatchRequest(
            target_frame_id=target_frame_id,
            base_frame_id=base_frame_id,
            owner=owner,
        )
        try:
            return self._frames.ExportPatch(req, timeout=self._effective_timeout(timeout))
        except grpc.RpcError as exc:
            raise decode_grpc_error(exc) from exc

    def export_changes(
        self,
        target_frame_id: str,
        owner: str,
        *,
        base_frame_id: str = "",
        directory: str = "",
        exclude: Iterable[str] = (),
        timeout: float | None = None,
    ) -> FrameChanges:
        """What changed between two Frames, with exact contents (`FrameService.ExportChanges`).

        ``directory`` is the absolute path to compare, by default everything. ``exclude`` lists
        what to leave out: names at any depth, like ``.git``, and paths relative to ``directory``
        that begin with ``/``. There are no wildcards. Look at ``left_out`` of the result: nobody
        has checked what is there. All contents are held in memory.
        """
        self._ensure_negotiated(timeout=timeout)
        if self._server_info is None or self._server_info.api_minor < 12:
            raise ForkloomError("export_changes requires a daemon with api_minor >= 12")
        if isinstance(exclude, str):
            raise TypeError("exclude is a list of names and paths, not one string")
        req = pb.ExportChangesRequest(
            target_frame_id=target_frame_id,
            base_frame_id=base_frame_id,
            owner=owner,
            directory=directory,
            exclude=exclude,
        )
        begin = pb.ExportBegin()
        got: list[tuple[pb.FrameChange, list[bytes]]] = []
        left_out: list[str] = []
        end: pb.ExportEnd | None = None
        try:
            for event in self._frames.ExportChanges(
                req, timeout=self._effective_timeout(timeout)
            ):
                which = event.WhichOneof("event")
                if which == "begin":
                    begin = event.begin
                elif which == "change":
                    got.append((event.change, []))
                elif which == "data" and got:
                    got[-1][1].append(event.data)
                elif which == "left_out":
                    left_out.extend(event.left_out.paths)
                elif which == "end":
                    end = event.end
        except grpc.RpcError as exc:
            raise decode_grpc_error(exc) from exc
        changes = [
            FrameChange(
                path=c.path,
                kind=c.kind,
                file_kind=c.file_kind,
                executable=c.executable,
                contents=b"".join(parts),
                symlink_target=c.symlink_target,
            )
            for c, parts in got
        ]
        if (
            end is None
            or end.changes != len(changes)
            or end.bytes != sum(len(c.contents) for c in changes)
            or any(c.size != len(new.contents) for (c, _), new in zip(got, changes))
            or sum(e.left_out for e in end.excluded) != len(left_out)
        ):
            raise ForkloomError("the changes did not arrive whole")
        return FrameChanges(
            base_frame_id=begin.base_frame_id,
            target_frame_id=begin.target_frame_id,
            changes=changes,
            left_out=left_out,
            left_out_by_rule=[(e.rule, e.left_out) for e in end.excluded],
        )

    # =========================================================================
    # WorldService (11 RPCs)
    # =========================================================================

    def create_world(
        self,
        owner: str,
        base_frame_id: str,
        *,
        driver: int = pb.DRIVER_KIND_NAMESPACE,
        labels: Mapping[str, str] | None = None,
        lease_ttl_ms: int = 0,
        egress: Iterable[pb.EgressRoute] = (),
        tls_routes: Iterable[pb.TlsRoute] = (),
        tcp_routes: Iterable[pb.TcpRoute] = (),
        disk_limit_bytes: int = 0,
        idempotency_key: pb.IdempotencyKey | None = None,
        timeout: float | None = None,
    ) -> pb.CreateWorldResponse:
        """Create a stateful sandbox World from a Base Frame (`WorldService.CreateWorld`).

        ``egress`` lists the HTTPS upstreams the World may use through the gateway's
        proxy, ``tls_routes`` the names it may open TLS connections to by itself, and
        ``tcp_routes`` those for any other TCP connection, each with its port; without all of
        them the World has no network. The World can send anything to a host in the last two.

        ``disk_limit_bytes`` is the most that the World's changes may take up on disk, from
        16 MiB to the daemon's own limit, which is the default.
        """
        self._ensure_negotiated(timeout=timeout)
        egress = list(egress)
        if egress and (self._server_info is None or self._server_info.api_minor < 6):
            # Older daemons ignore the field and would create a World without egress.
            raise ForkloomError("egress requires a daemon with api_minor >= 6")
        tls_routes = list(tls_routes)
        if tls_routes and (self._server_info is None or self._server_info.api_minor < 7):
            raise ForkloomError("tls_routes requires a daemon with api_minor >= 7")
        tcp_routes = list(tcp_routes)
        if tcp_routes and (self._server_info is None or self._server_info.api_minor < 9):
            raise ForkloomError("tcp_routes requires a daemon with api_minor >= 9")
        if disk_limit_bytes and (self._server_info is None or self._server_info.api_minor < 10):
            raise ForkloomError("disk_limit_bytes requires a daemon with api_minor >= 10")
        req = pb.CreateWorldRequest(
            owner=owner,
            base_frame_id=base_frame_id,
            driver=driver,
            labels=dict(labels) if labels else None,
            lease_ttl_ms=lease_ttl_ms,
            idempotency_key=idempotency_key,
            egress=egress,
            tls_routes=tls_routes,
            tcp_routes=tcp_routes,
            disk_limit_bytes=disk_limit_bytes,
        )
        try:
            return self._worlds.CreateWorld(req, timeout=self._effective_timeout(timeout))
        except grpc.RpcError as exc:
            raise decode_grpc_error(exc) from exc

    def get_world(
        self,
        world_id: str,
        *,
        timeout: float | None = None,
    ) -> pb.GetWorldResponse:
        """Fetch World state, epoch, and fencing token (`WorldService.GetWorld`)."""
        self._ensure_negotiated(timeout=timeout)
        req = pb.GetWorldRequest(world_id=world_id)
        try:
            return self._worlds.GetWorld(req, timeout=self._effective_timeout(timeout))
        except grpc.RpcError as exc:
            raise decode_grpc_error(exc) from exc

    def destroy_world(
        self,
        world_id: str,
        owner: str,
        fencing_token: FencingTokenInput,
        *,
        idempotency_key: pb.IdempotencyKey | None = None,
        timeout: float | None = None,
    ) -> pb.DestroyWorldResponse:
        """Destroy a running World (`WorldService.DestroyWorld`)."""
        self._ensure_negotiated(timeout=timeout)
        req = pb.DestroyWorldRequest(
            world_id=world_id,
            owner=owner,
            fencing_token=make_fencing_token(fencing_token),
            idempotency_key=idempotency_key,
        )
        try:
            return self._worlds.DestroyWorld(
                req, timeout=self._effective_timeout(timeout)
            )
        except grpc.RpcError as exc:
            raise decode_grpc_error(exc) from exc

    def acquire_fence(
        self,
        world_id: str,
        owner: str,
        *,
        timeout: float | None = None,
    ) -> pb.AcquireFenceResponse:
        """Monotonically bump a World's fencing token (`WorldService.AcquireFence`)."""
        self._ensure_negotiated(timeout=timeout)
        req = pb.AcquireFenceRequest(world_id=world_id, owner=owner)
        try:
            return self._worlds.AcquireFence(
                req, timeout=self._effective_timeout(timeout)
            )
        except grpc.RpcError as exc:
            raise decode_grpc_error(exc) from exc

    def renew_world_lease(
        self,
        world_id: str,
        owner: str,
        fencing_token: FencingTokenInput,
        *,
        timeout: float | None = None,
    ) -> pb.RenewWorldLeaseResponse:
        """Renew a World's lease TTL (`WorldService.RenewWorldLease`)."""
        self._ensure_negotiated(timeout=timeout)
        req = pb.RenewWorldLeaseRequest(
            world_id=world_id,
            owner=owner,
            fencing_token=make_fencing_token(fencing_token),
        )
        try:
            return self._worlds.RenewWorldLease(
                req, timeout=self._effective_timeout(timeout)
            )
        except grpc.RpcError as exc:
            raise decode_grpc_error(exc) from exc

    def exec(
        self,
        world_id: str,
        owner: str,
        fencing_token: FencingTokenInput,
        argv: Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        cwd: str = "",
        timeout_ms: int = 0,
        max_output_bytes: int = 0,
        stream: bool = True,
        detached: bool = False,
        idempotency_key: pb.IdempotencyKey | None = None,
        timeout: float | None = None,
    ) -> Iterator[pb.ExecEvent]:
        """Execute a command in a World and stream `ExecEvent` messages (`WorldService.Exec`).

        Processes left behind by a command are killed when it ends. With ``detached=True`` the
        command is started in the background instead and runs until the World is destroyed; the
        result then carries no exit code and no output, and ``timeout_ms`` must be 0.
        """
        self._ensure_negotiated(timeout=timeout)
        if detached and (self._server_info is None or self._server_info.api_minor < 1):
            # Older daemons ignore the field and would run the command in the foreground.
            raise ForkloomError("detached Exec requires a daemon with api_minor >= 1")
        req = pb.ExecRequest(
            world_id=world_id,
            owner=owner,
            fencing_token=make_fencing_token(fencing_token),
            argv=list(argv),
            env=dict(env) if env else None,
            cwd=cwd,
            timeout_ms=timeout_ms,
            max_output_bytes=max_output_bytes,
            stream=stream,
            idempotency_key=idempotency_key,
            detached=detached,
        )

        def _event_stream() -> Iterator[pb.ExecEvent]:
            try:
                call = self._worlds.Exec(req, timeout=self._effective_timeout(timeout))
                for event in call:
                    yield event
            except grpc.RpcError as exc:
                raise decode_grpc_error(exc) from exc

        return _event_stream()

    def exec_collect(
        self,
        world_id: str,
        owner: str,
        fencing_token: FencingTokenInput,
        argv: Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        cwd: str = "",
        timeout_ms: int = 0,
        max_output_bytes: int = 0,
        stream: bool = True,
        detached: bool = False,
        idempotency_key: pb.IdempotencyKey | None = None,
        on_chunk: Callable[[pb.ExecOutputChunk], None] | None = None,
        timeout: float | None = None,
    ) -> pb.ExecResult:
        """Consume an `Exec` stream, optionally invoking `on_chunk`, and return `ExecResult`."""
        terminal: pb.ExecResult | None = None
        for event in self.exec(
            world_id,
            owner,
            fencing_token,
            argv,
            env=env,
            cwd=cwd,
            timeout_ms=timeout_ms,
            max_output_bytes=max_output_bytes,
            stream=stream,
            detached=detached,
            idempotency_key=idempotency_key,
            timeout=timeout,
        ):
            kind = event.WhichOneof("event")
            if kind == "chunk" and on_chunk is not None:
                on_chunk(event.chunk)
            elif kind == "result":
                terminal = event.result
        if terminal is None:
            raise ForkloomError("Exec stream terminated without a terminal ExecResult")
        return terminal

    def checkpoint(
        self,
        world_id: str,
        owner: str,
        fencing_token: FencingTokenInput,
        *,
        durability: int = pb.FRAME_DURABILITY_DURABLE,
        labels: Mapping[str, str] | None = None,
        pin: pb.PinSpec | None = None,
        timeline_name: str = "",
        expected_old_timeline_head: str = "",
        perform_syncfs: bool = False,
        idempotency_key: pb.IdempotencyKey | None = None,
        timeout: float | None = None,
    ) -> pb.CheckpointResponse:
        """Snapshot a World into a new immutable Frame (`WorldService.Checkpoint`)."""
        self._ensure_negotiated(timeout=timeout)
        req = pb.CheckpointRequest(
            world_id=world_id,
            owner=owner,
            fencing_token=make_fencing_token(fencing_token),
            durability=durability,
            labels=dict(labels) if labels else None,
            pin=pin,
            timeline_name=timeline_name,
            expected_old_timeline_head=expected_old_timeline_head,
            perform_syncfs=perform_syncfs,
            idempotency_key=idempotency_key,
        )
        try:
            return self._worlds.Checkpoint(
                req, timeout=self._effective_timeout(timeout)
            )
        except grpc.RpcError as exc:
            raise decode_grpc_error(exc) from exc

    def _needs_files(self, timeout: float | None) -> None:
        self._ensure_negotiated(timeout=timeout)
        if self._server_info is None or self._server_info.api_minor < 11:
            raise ForkloomError("files of a World require a daemon with api_minor >= 11")

    def _deadline(self, timeout: float | None) -> Callable[[], float | None]:
        """What is left of the timeout of an operation that takes several calls."""
        total = self._effective_timeout(timeout)
        if total is None:
            return lambda: None
        end = time.monotonic() + total
        return lambda: max(end - time.monotonic(), 0.0)

    def read_file(
        self,
        world_id: str,
        owner: str,
        path: str,
        *,
        max_bytes: int = DEFAULT_MAX_READ_BYTES,
        timeout: float | None = None,
    ) -> bytes:
        """Read a file of a running World (`WorldService.ReadFile`). Needs api_minor >= 11.

        A file of more than 512 KiB comes in several calls. If it changes meanwhile, it is read
        again, up to three times. Some changes cannot be seen: for contents that are sure to
        belong together, stop what writes the file first. ``timeout`` is for all of it.
        """
        self._needs_files(timeout)
        left = self._deadline(timeout)
        for _ in range(READ_ATTEMPTS):
            parts: list[bytes] = []
            got = 0
            first: pb.ReadFileResponse | None = None
            while True:
                req = pb.ReadFileRequest(world_id=world_id, owner=owner, path=path, offset=got)
                try:
                    r = self._worlds.ReadFile(req, timeout=left())
                except grpc.RpcError as exc:
                    raise decode_grpc_error(exc) from exc
                # A file of /sys, for example, does not know its size; one piece is the whole.
                whole = first is None and r.eof
                if first is None:
                    first = r
                parts.append(r.data)
                got += len(r.data)
                if got > max_bytes or (first.size > max_bytes and not whole):
                    raise ForkloomError(f"{path!r} has more than max_bytes ({max_bytes}) bytes")
                if whole:
                    return r.data
                same = (r.size, r.ctime_ns) == (first.size, first.ctime_ns)
                if not same or got > first.size or not (r.data or r.eof):
                    break
                if r.eof:
                    if got == first.size:
                        return b"".join(parts)
                    break
        raise ForkloomError(f"{path!r} changed while it was read, {READ_ATTEMPTS} times")

    def write_file(
        self,
        world_id: str,
        owner: str,
        fencing_token: FencingTokenInput,
        path: str,
        data: TarPayload,
        *,
        mode: int = 0,
        create_parents: bool = False,
        idempotency_key: pb.IdempotencyKey | None = None,
        chunk_size: int = DEFAULT_IMPORT_CHUNK_SIZE,
        timeout: float | None = None,
    ) -> pb.WriteFileResponse:
        """Write a file of a running World (`WorldService.WriteFile`). Needs api_minor >= 11.

        The new file takes the place of an old one at once, or not at all. ``mode`` 0 keeps the
        permissions of the old one; a new one gets 0644.
        """
        self._needs_files(timeout)
        header = pb.WriteFileHeader(
            world_id=world_id,
            owner=owner,
            fencing_token=make_fencing_token(fencing_token),
            path=path,
            mode=mode,
            create_parents=create_parents,
            idempotency_key=idempotency_key,
        )
        return self._upload(
            self._worlds.WriteFile,
            pb.WriteFileRequest(header=header),
            (pb.WriteFileRequest(data=c) for c in _iter_tar_chunks(data, chunk_size)),
            pb.WriteFileRequest(end=True),
            timeout,
        )

    def unpack_tar(
        self,
        world_id: str,
        owner: str,
        fencing_token: FencingTokenInput,
        directory: str,
        tar_data: TarPayload,
        *,
        create_parents: bool = False,
        idempotency_key: pb.IdempotencyKey | None = None,
        chunk_size: int = DEFAULT_IMPORT_CHUNK_SIZE,
        timeout: float | None = None,
    ) -> pb.UnpackTarResponse:
        """Unpack a tar, which is not compressed, into a directory of a running World
        (`WorldService.UnpackTar`). Needs api_minor >= 11.

        After an error, what was unpacked before it stays.
        """
        self._needs_files(timeout)
        header = pb.UnpackTarHeader(
            world_id=world_id,
            owner=owner,
            fencing_token=make_fencing_token(fencing_token),
            directory=directory,
            create_parents=create_parents,
            idempotency_key=idempotency_key,
        )
        return self._upload(
            self._worlds.UnpackTar,
            pb.UnpackTarRequest(header=header),
            (pb.UnpackTarRequest(data=c) for c in _iter_tar_chunks(tar_data, chunk_size)),
            pb.UnpackTarRequest(end=True),
            timeout,
        )

    def _upload(self, call, header, pieces, end, timeout):  # type: ignore[no-untyped-def]
        # grpc cancels the call if reading the data fails, and does not say why.
        failed: list[Exception] = []

        def _request_stream():  # type: ignore[no-untyped-def]
            yield header
            try:
                yield from pieces
            except Exception as exc:
                failed.append(exc)
                raise
            yield end

        try:
            return call(_request_stream(), timeout=self._effective_timeout(timeout))
        except grpc.RpcError as exc:
            if failed:
                raise failed[0] from exc
            raise decode_grpc_error(exc) from exc

    def list_directory(
        self,
        world_id: str,
        owner: str,
        path: str,
        *,
        max_entries: int = DEFAULT_MAX_ENTRIES,
        timeout: float | None = None,
    ) -> list[pb.DirectoryEntry]:
        """List a directory of a running World (`WorldService.ListDirectory`), sorted by the
        bytes of the names. Needs api_minor >= 11. ``timeout`` is for all of it.
        """
        self._needs_files(timeout)
        left = self._deadline(timeout)
        entries: list[pb.DirectoryEntry] = []
        after = b""
        while True:
            req = pb.ListDirectoryRequest(world_id=world_id, owner=owner, path=path, after=after)
            try:
                r = self._worlds.ListDirectory(req, timeout=left())
            except grpc.RpcError as exc:
                raise decode_grpc_error(exc) from exc
            entries.extend(r.entries)
            after = r.next
            if len(entries) > max_entries or (after and len(entries) == max_entries):
                raise ForkloomError(f"{path!r} has more than max_entries ({max_entries}) entries")
            if not after:
                return entries
            if not r.entries:
                raise ForkloomError(f"the list of {path!r} does not go on")
