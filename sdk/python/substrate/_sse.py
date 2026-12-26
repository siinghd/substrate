"""Exec output streaming.

An event counts only once its terminating blank line has arrived. The resume
offset moves at that moment and never earlier, so a connection cut anywhere
inside an event loses nothing and repeats nothing.
"""

from __future__ import annotations

import base64
import binascii
import http.client
import json
import time
from typing import Iterator, NamedTuple, Optional

from ._errors import (APIError, StreamProtocolError, SubstrateConnectionError,
                      SubstrateTimeoutError)
from ._http import HTTP, MAX_RETRY_AFTER, RETRY_STATUSES, segment

# Server chunks are 32 KiB; anything near this size is not our protocol.
MAX_EVENT_BYTES = 8 << 20
# Connections in a row that fail before the server accepts the stream.
MAX_CONNECT_FAILURES = 10


class Event(NamedTuple):
    name: str
    data: bytes
    id: str


class EventParser:
    """Incremental server-sent-events parser working on raw bytes."""

    def __init__(self) -> None:
        self._buf = bytearray()
        self._scanned = 0
        self._size = 0
        self._reset()

    def _reset(self) -> None:
        self._name = ""
        self._id = ""
        self._data: list = []
        self._size = 0

    def feed(self, chunk: bytes) -> Iterator[Event]:
        self._buf += chunk
        start = 0
        while True:
            end = self._buf.find(b"\n", max(start, self._scanned))
            if end < 0:
                break
            line = bytes(self._buf[start:end])
            start = end + 1
            self._size += len(line)
            if line.endswith(b"\r"):
                line = line[:-1]
            if line:
                self._field(line)
            elif self._name or self._data:
                event = Event(self._name, b"\n".join(self._data), self._id)
                self._reset()
                yield event
            else:
                self._reset()
        del self._buf[:start]
        self._scanned = len(self._buf)
        if self._size + len(self._buf) > MAX_EVENT_BYTES:
            raise StreamProtocolError("exec stream event is too large")

    def _field(self, line: bytes) -> None:
        name, _, value = line.partition(b":")
        if value.startswith(b" "):
            value = value[1:]
        if name == b"event":
            self._name = value.decode("utf-8", "replace")
        elif name == b"id":
            self._id = value.decode("utf-8", "replace")
        elif name == b"data":
            self._data.append(value)
        # An empty name is a ": ping" comment; other fields are not ours.


class DeadlineExceeded(Exception):
    """The caller's own deadline passed, as opposed to one slow read."""


class ExitStatus(NamedTuple):
    exit_code: Optional[int]
    state: str


class ExecStream:
    """Follows one exec's output across reconnects.

    Iterating yields raw chunks. When iteration ends normally `exit` is set.
    `deadline` is a time.monotonic() value; passing it raises
    DeadlineExceeded, with `offset` still valid for resuming.
    """

    def __init__(self, http_client: HTTP, exec_id: str, offset: int = 0,
                 deadline: Optional[float] = None):
        self._http = http_client
        self._path = f"/v1/execs/{segment(exec_id)}/stream"
        self._deadline = deadline
        self.offset = offset
        self.exit: Optional[ExitStatus] = None

    def __iter__(self) -> Iterator[bytes]:
        failures = 0
        while self.exit is None:
            before = self.offset
            accepted = False
            retry_after = None
            try:
                resp = self._http.open("GET", f"{self._path}?offset={self.offset}&encoding=base64",
                                       headers={"Accept": "text/event-stream"},
                                       timeout=self._read_timeout())
                accepted = True
                with resp:
                    yield from self._read(resp)
            except APIError as e:
                if e.status not in RETRY_STATUSES:
                    raise
                if e.retry_after is not None and e.retry_after > MAX_RETRY_AFTER:
                    raise
                retry_after = e.retry_after
                error: Exception = e
            except (SubstrateConnectionError, SubstrateTimeoutError) as e:
                # Silence and dropped connections are normal for a long
                # command; reconnect from the last committed offset.
                error = e
            if self.exit is not None:
                return
            if accepted:
                failures = 0
            else:
                failures += 1
                if failures >= MAX_CONNECT_FAILURES:
                    raise error
            if self.offset > before:
                continue
            delay = retry_after if retry_after is not None else self._http.backoff(max(failures, 1))
            if self._deadline is not None:
                delay = min(delay, max(0.0, self._deadline - time.monotonic()))
            time.sleep(delay)

    def _read_timeout(self) -> float:
        if self._deadline is None:
            return self._http.timeout
        left = self._deadline - time.monotonic()
        if left <= 0:
            raise DeadlineExceeded("exec deadline exceeded")
        return min(self._http.timeout, left)

    def _read(self, resp) -> Iterator[bytes]:
        parser = EventParser()
        while True:
            sock = getattr(resp, "substrate_sock", None)
            timeout = self._read_timeout()
            if sock is not None:
                sock.settimeout(timeout)
            try:
                chunk = resp.read1(65536)
            except (OSError, http.client.HTTPException) as e:
                raise SubstrateConnectionError(f"exec stream interrupted: {e!r}") from e
            if not chunk:
                return
            for event in parser.feed(chunk):
                raw = self._handle(event)
                if raw:
                    yield raw
                if self.exit is not None:
                    return

    def _handle(self, event: Event) -> bytes:
        if event.name in ("output.b64", "output"):
            if event.name == "output.b64":
                try:
                    raw = base64.b64decode(event.data, validate=True)
                except binascii.Error as e:
                    raise StreamProtocolError(f"exec stream sent invalid base64: {e}") from e
            else:
                # Servers without encoding=base64. Their escaping is ambiguous
                # for a literal backslash-n, which is why it was replaced.
                raw = event.data.replace(b"\\n", b"\n").replace(b"\\r", b"\r")
            self.offset = int(event.id) if event.id.isdigit() else self.offset + len(raw)
            return raw
        if event.name == "exit":
            try:
                payload = json.loads(event.data)
            except ValueError:
                payload = None
            payload = payload if isinstance(payload, dict) else {}
            code = payload.get("exit_code")
            self.exit = ExitStatus(code if isinstance(code, int) else None, str(payload.get("state") or ""))
        elif event.name == "error":
            raise StreamProtocolError("exec stream failed: " + event.data.decode("utf-8", "replace"))
        # "timeout" means the server recycled a long stream: it closes the
        # connection and the loop reconnects. Unknown events are ignored.
        return b""
