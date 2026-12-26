"""Exception hierarchy.

SubstrateError
  APIError                     the server answered with an error status
    AuthenticationError        401
    PermissionDeniedError      403
    NotFoundError              404
    ConflictError              409
    QuotaExceededError         402, or code "quota_exceeded"
    RateLimitError             429
  SubstrateConnectionError     no usable answer (also a builtin ConnectionError)
  SubstrateTimeoutError        no answer in time (also a builtin TimeoutError)
  StreamProtocolError          the exec stream was not understood
  SandboxError
    SandboxStartError          the sandbox can no longer reach the wanted state
    WaitTimeoutError           wait() ran out of time (also a builtin TimeoutError)
    ExecTimeoutError           exec ran out of time (also a builtin TimeoutError)
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Optional

if TYPE_CHECKING:
    from ._client import Sandbox


class SubstrateError(Exception):
    """Base class of everything this package raises on purpose."""

    # Set when the failure happened while following an exec, so the caller can
    # still inspect or kill a process that is running remotely.
    exec_id: str = ""


class APIError(SubstrateError):
    def __init__(self, status: int, code: str, message: str, fix: str = "",
                 request_id: str = "", retry_after: Optional[float] = None):
        super().__init__(f"[{status}] {code}: {message}" + (f" (fix: {fix})" if fix else ""))
        self.status = status
        self.code = code
        self.message = message
        self.fix = fix
        self.request_id = request_id
        self.retry_after = retry_after


class AuthenticationError(APIError):
    pass


class PermissionDeniedError(APIError):
    pass


class NotFoundError(APIError):
    pass


class ConflictError(APIError):
    pass


class QuotaExceededError(APIError):
    pass


class RateLimitError(APIError):
    pass


class SubstrateConnectionError(SubstrateError, ConnectionError):
    pass


class SubstrateTimeoutError(SubstrateError, TimeoutError):
    pass


class StreamProtocolError(SubstrateError):
    pass


class SandboxError(SubstrateError):
    pass


class SandboxStartError(SandboxError):
    def __init__(self, sandbox: "Sandbox", state: str, server_error: str):
        super().__init__(f"sandbox {sandbox.id} is {state}: {server_error or 'no reason given by the server'}")
        self.sandbox = sandbox
        self.state = state
        self.server_error = server_error


class WaitTimeoutError(SandboxError, TimeoutError):
    pass


class ExecTimeoutError(SandboxError, TimeoutError):
    """The exec outlived its timeout.

    `output_bytes` holds what arrived so far and `offset` is where a later
    `client.exec(exec_id).stream(offset)` would continue. `killed` says whether
    the kill request was accepted.
    """

    def __init__(self, exec_id: str, timeout: float, output_bytes: bytes, offset: int, killed: bool):
        super().__init__(f"exec {exec_id} did not finish within {timeout:g}s"
                         + (" and was killed" if killed else " and may still be running"))
        self.exec_id = exec_id
        self.output_bytes = output_bytes
        self.output = output_bytes.decode("utf-8", "replace")
        self.offset = offset
        self.killed = killed


_BY_STATUS = {
    401: AuthenticationError,
    402: QuotaExceededError,
    403: PermissionDeniedError,
    404: NotFoundError,
    409: ConflictError,
    429: RateLimitError,
}


def error_from_response(status: int, payload: bytes, request_id: str = "",
                        retry_after: Optional[float] = None) -> APIError:
    """Build the most specific APIError, whatever shape the body has."""
    text = payload.decode("utf-8", "replace").strip()
    try:
        parsed = json.loads(text)
    except ValueError:
        parsed = None
    body = parsed if isinstance(parsed, dict) else {}
    code = str(body.get("code") or "http_error")
    message = str(body.get("message") or text[:500] or "the server sent no error message")
    cls = QuotaExceededError if code == "quota_exceeded" else _BY_STATUS.get(status, APIError)
    return cls(status, code, message, str(body.get("fix") or ""),
               str(body.get("request_id") or request_id), retry_after)
