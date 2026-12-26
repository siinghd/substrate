"""HTTP layer: one place for auth, idempotency keys, retries and timeouts."""

from __future__ import annotations

import email.utils
import http.client
import json
import random
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any, Optional

from ._errors import (APIError, SubstrateConnectionError, SubstrateTimeoutError,
                      error_from_response)
from ._version import __version__

MUTATING = ("POST", "PUT", "DELETE")
RETRY_STATUSES = (429, 502, 503, 504)
# The server refused before doing any work, so even a call it cannot
# deduplicate may be sent again.
REJECTED_STATUSES = (429, 503)
MAX_RETRY_AFTER = 60.0
MAX_BACKOFF = 8.0


class _KeepSocket:
    """Lets the reader change the socket timeout after the headers arrived.

    urllib fixes one timeout per request, but a stream has to be bounded by
    whatever is left of the caller's deadline at each read.
    """

    def getresponse(self):
        sock = self.sock
        resp = super().getresponse()
        resp.substrate_sock = sock
        return resp


class _HTTPConnection(_KeepSocket, http.client.HTTPConnection):
    pass


class _HTTPSConnection(_KeepSocket, http.client.HTTPSConnection):
    pass


class _HTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_HTTPConnection, req)


class _HTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_HTTPSConnection, req)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    # urllib would resend the Authorization header to the redirect target,
    # whatever host that is. The API never redirects, so refuse.
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class HTTP:
    def __init__(self, base_url: str, api_key: str, timeout: float = 60.0, max_retries: int = 2,
                 retry_base_delay: float = 0.25):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout
        self.max_retries = max_retries
        self.retry_base_delay = retry_base_delay
        self._opener = urllib.request.build_opener(_HTTPHandler, _HTTPSHandler, _NoRedirect)

    def backoff(self, attempt: int) -> float:
        """Full-jitter exponential backoff."""
        return random.uniform(0, min(MAX_BACKOFF, self.retry_base_delay * 2 ** attempt))

    def open(self, method: str, path: str, data: Optional[bytes] = None,
             headers: Optional[dict] = None, timeout: Optional[float] = None):
        """Send one request, once. Returns the open response, or raises."""
        hdrs = {"User-Agent": f"substrate-python/{__version__}", **(headers or {})}
        if self.api_key:
            hdrs["Authorization"] = f"Bearer {self.api_key}"
        req = urllib.request.Request(self.base_url + path, data=data, method=method, headers=hdrs)
        try:
            return self._opener.open(req, timeout=self.timeout if timeout is None else timeout)
        except urllib.error.HTTPError as e:
            with e:
                try:
                    payload = e.read()
                except (OSError, http.client.HTTPException):
                    payload = b""  # the status alone is still worth reporting
                raise error_from_response(e.code, payload, e.headers.get("X-Request-Id") or "",
                                          _retry_after(e.headers.get("Retry-After"))) from None
        except (OSError, http.client.HTTPException) as e:
            raise _connection_error(method, path, e) from e

    def request(self, method: str, path: str, body: Any = None, raw_body: Optional[bytes] = None,
                idempotency_key: str = "", replay_safe: bool = True,
                deadline: Optional[float] = None) -> bytes:
        """Send a request and read the whole body, retrying transient failures.

        Every attempt of one call carries the same Idempotency-Key, so the
        server can recognise a retry. Pass replay_safe=False for a call the
        server might not deduplicate. `deadline` is a time.monotonic() value
        that bounds all attempts together.
        """
        headers = {}
        data = raw_body
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        elif raw_body is not None:
            headers["Content-Type"] = "application/octet-stream"
        if method in MUTATING:
            headers["Idempotency-Key"] = idempotency_key or f"py-{uuid.uuid4()}"

        started = time.monotonic()
        attempt = 0
        while True:
            timeout = self.timeout
            if deadline is not None:
                timeout = min(timeout, deadline - time.monotonic())
                if timeout <= 0:
                    raise SubstrateTimeoutError(f"{method} {path}: deadline exceeded")
            try:
                with self.open(method, path, data, headers, timeout) as resp:
                    try:
                        return resp.read()
                    except (OSError, http.client.HTTPException) as e:
                        raise _connection_error(method, path, e) from e
            except APIError as e:
                if e.code == "idempotency_in_progress":
                    # Our own earlier attempt is still running. Waiting for it
                    # is progress, not failure, so it costs no retry.
                    if time.monotonic() - started > self.timeout:
                        raise
                    delay = e.retry_after if e.retry_after is not None else 0.5
                else:
                    retryable = RETRY_STATUSES if replay_safe else REJECTED_STATUSES
                    if e.status not in retryable or attempt >= self.max_retries:
                        raise
                    delay = e.retry_after if e.retry_after is not None else self.backoff(attempt)
                    attempt += 1
                error: Exception = e
            except (SubstrateConnectionError, SubstrateTimeoutError) as e:
                if not replay_safe or attempt >= self.max_retries:
                    raise
                delay = self.backoff(attempt)
                attempt += 1
                error = e
            if delay > MAX_RETRY_AFTER or (deadline is not None and time.monotonic() + delay >= deadline):
                raise error
            time.sleep(delay)

    def json(self, method: str, path: str, body: Any = None, **kw) -> dict:
        out = self.request(method, path, body, **kw)
        if not out:
            return {}
        try:
            parsed = json.loads(out)
        except ValueError:
            parsed = None
        if not isinstance(parsed, dict):
            raise SubstrateConnectionError(
                f"{method} {path}: expected a JSON object, got {out[:80]!r}; check the base URL")
        return parsed


def query(**params: Any) -> str:
    """Encode query parameters, leaving out the unset ones."""
    pairs = [(k, "true" if v is True else v) for k, v in params.items() if v not in (None, "", False)]
    return "?" + urllib.parse.urlencode(pairs) if pairs else ""


def segment(value: str) -> str:
    """Escape one path segment. An id must never select a different route."""
    if value in ("", ".", ".."):
        raise ValueError(f"invalid id {value!r}")
    return urllib.parse.quote(value, safe="")


def fs_path(path: str, directory: bool = False) -> str:
    """Escape a sandbox path for the /fs/ routes, keeping "/" separators."""
    if not path.startswith("/"):
        raise ValueError(f"sandbox paths must be absolute, got {path!r}")
    parts = [p for p in path.split("/") if p]
    if "." in parts or ".." in parts:
        # HTTP stacks resolve dot segments, which would address another route.
        raise ValueError(f"sandbox paths must not contain '.' or '..' segments, got {path!r}")
    if not directory and path.endswith("/"):
        raise ValueError(f"{path!r} names a directory, not a file")
    return "/" + "/".join(urllib.parse.quote(p, safe="") for p in parts)


def _retry_after(value: Optional[str]) -> Optional[float]:
    if not value:
        return None
    try:
        return max(0.0, float(value))
    except ValueError:
        pass
    try:
        return max(0.0, email.utils.parsedate_to_datetime(value).timestamp() - time.time())
    except (TypeError, ValueError):
        return None


def _connection_error(method: str, path: str, e: Exception) -> Exception:
    reason = e.reason if isinstance(e, urllib.error.URLError) else e
    # Before Python 3.10 socket.timeout was not a TimeoutError.
    if isinstance(reason, (TimeoutError, socket.timeout)):
        return SubstrateTimeoutError(f"{method} {path}: timed out")
    return SubstrateConnectionError(f"{method} {path}: {reason or type(e).__name__}")
