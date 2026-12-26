from __future__ import annotations

import codecs
import datetime
import time
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Set, Union

from ._errors import (ConflictError, ExecTimeoutError, SandboxError, SandboxStartError,
                      SubstrateError, SubstrateTimeoutError, WaitTimeoutError)
from ._http import HTTP, fs_path, query, segment
from ._models import (DirEntry, ExecInfo, Invoice, LifecycleEvent, Listing, Port, Snapshot,
                      Template, UsageRow)
from ._sse import DeadlineExceeded, ExecStream

# The server's own ceiling on page size.
PAGE_SIZE = 500
# The server reads at most 1 MiB of stdin per request and ignores the rest.
STDIN_CHUNK = 1 << 20
# States from which a sandbox can no longer reach a live state by itself.
DEAD_STATES = ("error", "destroying", "destroyed")

Millis = Union[int, datetime.datetime]


class ExecResult:
    """Outcome of a finished exec. stdout and stderr arrive as one stream."""

    def __init__(self, exec_id: str, exit_code: int, output: Union[bytes, str], state: str = "exited"):
        self.exec_id = exec_id
        self.exit_code = exit_code
        self.output_bytes = output.encode() if isinstance(output, str) else output
        self.state = state

    @property
    def output(self) -> str:
        """The output as text; bytes that are not UTF-8 become U+FFFD."""
        return self.output_bytes.decode("utf-8", "replace")

    @property
    def killed(self) -> bool:
        return self.state == "killed"

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and self.state == "exited"

    def __repr__(self) -> str:
        return f"ExecResult(exec_id={self.exec_id!r}, state={self.state!r}, exit_code={self.exit_code})"


class Exec:
    """A process started in a sandbox. It keeps running if you stop reading."""

    def __init__(self, http: HTTP, exec_id: str):
        self._http = http
        self.id = exec_id

    def _path(self, suffix: str = "") -> str:
        return f"/v1/execs/{segment(self.id)}{suffix}"

    def status(self) -> ExecInfo:
        return self._http.json("GET", self._path())  # type: ignore[return-value]

    def stream(self, offset: int = 0) -> Iterator[bytes]:
        """Yield raw output from a byte offset until the process ends."""
        return iter(ExecStream(self._http, self.id, offset))

    def wait(self, timeout: Optional[float] = None, on_output: Optional[Callable[[str], None]] = None,
             on_output_bytes: Optional[Callable[[bytes], None]] = None,
             kill_on_timeout: bool = False) -> ExecResult:
        """Collect output until the process ends."""
        deadline = None if timeout is None else time.monotonic() + timeout
        return self._collect(timeout, deadline, on_output, on_output_bytes, kill_on_timeout)

    def _collect(self, timeout: Optional[float], deadline: Optional[float],
                 on_output: Optional[Callable[[str], None]],
                 on_output_bytes: Optional[Callable[[bytes], None]],
                 kill_on_timeout: bool, stdin: Optional[bytes] = None) -> ExecResult:
        output = bytearray()
        # A character may be split across two chunks, so decoding for the
        # callback has to carry state from one chunk to the next.
        decoder = codecs.getincrementaldecoder("utf-8")("replace")
        stream = ExecStream(self._http, self.id, 0, deadline)

        def emit(text: str) -> None:
            if on_output and text:
                on_output(text)

        try:
            if stdin is not None:
                self._feed_stdin(stdin, deadline)
            for chunk in stream:
                output += chunk
                if on_output_bytes:
                    on_output_bytes(chunk)
                emit(decoder.decode(chunk))
            emit(decoder.decode(b"", True))
            assert stream.exit is not None
            code, state = stream.exit
            if code is None:
                info = self.status()
                code, state = info.get("exit_code", -1), state or info.get("state", "")
            return ExecResult(self.id, code, bytes(output), state or "exited")
        except DeadlineExceeded:
            killed = kill_on_timeout and self._try_kill()
            raise ExecTimeoutError(self.id, timeout or 0.0, bytes(output), stream.offset, killed) from None
        except SubstrateError as e:
            # The process may still be running; the caller needs its id.
            e.exec_id = self.id
            raise

    def _feed_stdin(self, data: bytes, deadline: Optional[float]) -> None:
        try:
            self.write_stdin(data, close=True, _deadline=deadline)
        except ConflictError as e:
            # The process ended, or closed its stdin, without reading it all.
            # That is its choice (think `head -1`), not a failure.
            if e.code not in ("exec_finished", "stdin_closed"):
                raise
        except SubstrateTimeoutError:
            if deadline is not None and time.monotonic() >= deadline - 0.05:
                raise DeadlineExceeded() from None
            raise

    def _try_kill(self) -> bool:
        try:
            self.kill()
            return True
        except SubstrateError:
            return False  # reported through ExecTimeoutError.killed

    def kill(self) -> None:
        """Send SIGKILL. Killing an exec that already finished is not an error."""
        try:
            self._http.request("DELETE", self._path())
        except ConflictError as e:
            if e.code != "exec_finished":
                raise

    def write_stdin(self, data: Union[bytes, str], close: bool = False,
                    _deadline: Optional[float] = None) -> None:
        """Write to stdin; close=True then signals end of input."""
        if isinstance(data, str):
            data = data.encode()
        chunks = [data[i:i + STDIN_CHUNK] for i in range(0, len(data), STDIN_CHUNK)] or [b""]
        for i, chunk in enumerate(chunks):
            last = i == len(chunks) - 1
            if not chunk and not close:
                return
            self._http.request("POST", self._path("/stdin") + ("?close=1" if close and last else ""),
                               raw_body=chunk, deadline=_deadline)

    def close_stdin(self) -> None:
        """Signal end of input without writing anything."""
        self.write_stdin(b"", close=True)


class Sandbox:
    def __init__(self, http: HTTP, data: Dict[str, Any]):
        self._http = http
        self.id: str = data["id"]
        self._update(data)

    def _update(self, data: Dict[str, Any]) -> None:
        self.data = data
        self.state: str = data.get("state") or ""
        self.template_id: str = data.get("template_id") or ""
        self.external_user_id: str = data.get("external_user_id") or ""
        self.isolation: str = data.get("isolation") or ""
        self.mem_mib: int = data.get("mem_mib") or 0
        self.vcpus: int = data.get("vcpus") or 0
        self.created_at: str = data.get("created_at") or ""
        self.error: str = data.get("error") or ""

    def __repr__(self) -> str:
        return f"Sandbox(id={self.id!r}, state={self.state!r})"

    def _path(self, suffix: str = "") -> str:
        return f"/v1/sandboxes/{segment(self.id)}{suffix}"

    def reload(self, _deadline: Optional[float] = None) -> Dict[str, Any]:
        d = self._http.json("GET", self._path(), deadline=_deadline)
        self._update(d)
        return d

    def wait(self, states: Sequence[str] = ("running",), timeout: float = 30.0, poll: float = 0.1) -> "Sandbox":
        """Poll until the sandbox reaches one of `states`.

        Raises SandboxStartError as soon as that has become impossible, and
        WaitTimeoutError when time runs out.
        """
        if isinstance(states, str):
            states = (states,)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                self.reload(_deadline=deadline)
            except SubstrateTimeoutError:
                if time.monotonic() < deadline:
                    raise
                break
            if self._reached(states):
                return self
            time.sleep(max(0.0, min(poll, deadline - time.monotonic())))
        raise WaitTimeoutError(f"sandbox {self.id} did not reach {'/'.join(states)} within {timeout:g}s "
                               f"(state: {self.state or 'unknown'})")

    def _reached(self, states: Sequence[str]) -> bool:
        if self.state in states:
            return True
        on_the_way = self.state == "destroying" and "destroyed" in states
        if self.state in DEAD_STATES and not on_the_way:
            raise SandboxStartError(self, self.state, self.error)
        return False

    def exec_start(self, argv: Sequence[str], cwd: str = "", env: Optional[Dict[str, str]] = None,
                   tty: bool = False, idempotency_key: str = "") -> Exec:
        """Start a process and return at once with a handle to it."""
        if isinstance(argv, (str, bytes)):
            raise TypeError("argv must be a list of strings, e.g. ['bash', '-lc', 'make test']")
        d = self._http.json("POST", self._path("/exec"),
                            {"argv": list(argv), "cwd": cwd, "env": env or {}, "tty": tty},
                            idempotency_key=idempotency_key)
        return Exec(self._http, d["exec_id"])

    def exec(self, argv: Sequence[str], cwd: str = "", env: Optional[Dict[str, str]] = None,
             timeout: Optional[float] = 120.0, on_output: Optional[Callable[[str], None]] = None,
             tty: bool = False, stdin: Union[bytes, str, None] = None, kill_on_timeout: bool = True,
             on_output_bytes: Optional[Callable[[bytes], None]] = None,
             idempotency_key: str = "") -> ExecResult:
        """Run a command to completion.

        Pass `stdin` to send input and close it; without it stdin stays open
        and a command that reads to end of input will not finish.
        """
        if isinstance(stdin, str):
            stdin = stdin.encode()
        process = self.exec_start(argv, cwd, env, tty, idempotency_key)
        deadline = None if timeout is None else time.monotonic() + timeout
        return process._collect(timeout, deadline, on_output, on_output_bytes, kill_on_timeout, stdin)

    def read(self, path: str, offset: int = 0, length: int = 0) -> bytes:
        """Read a file, or `length` bytes of it (0 means to the end)."""
        return self._http.request("GET", self._path("/fs" + fs_path(path)
                                                    + query(offset=offset or None, length=length or None)))

    def write(self, path: str, data: Union[bytes, str], append: bool = False) -> None:
        """Write a file, creating parent directories."""
        if isinstance(data, str):
            data = data.encode()
        # Overwriting twice gives the same file; appending twice does not, and
        # servers do not all deduplicate PUT.
        self._http.request("PUT", self._path("/fs" + fs_path(path) + query(append=append)),
                           raw_body=data, replay_safe=not append)

    def list(self, path: str = "/") -> Listing:
        """List a directory completely, fetching as many pages as it takes."""
        entries: List[DirEntry] = []
        seen: Set[str] = set()
        cursor = after = ""
        while True:
            d = self._http.json("GET", self._path("/fs" + fs_path(path, directory=True)
                                                  + query(list=True, limit=PAGE_SIZE, cursor=cursor, after=after)))
            page = d.get("entries") or []
            # A server without paging sends the first page again.
            advanced = not page or page[0]["name"] not in seen
            if advanced:
                entries += page
                seen.update(e["name"] for e in page)
            more = bool(d.get("truncated") or d.get("next_cursor"))
            if not (more and page and advanced):
                truncated = more or not advanced
                total = max(len(entries), d.get("count") or 0)
                return Listing(entries, truncated, total)
            cursor = d.get("next_cursor") or ""
            after = page[-1]["name"]

    def remove(self, path: str) -> None:
        """Delete a file or a directory tree."""
        self._http.request("DELETE", self._path("/fs" + fs_path(path)))

    def expose_port(self, port: int, public: bool = False, idempotency_key: str = "") -> Port:
        return self._http.json("POST", self._path("/ports"), {"port": port, "public": public},
                               idempotency_key=idempotency_key)  # type: ignore[return-value]

    def close_port(self, port: int) -> None:
        self._http.request("DELETE", self._path(f"/ports/{int(port)}"))

    def pause(self, idempotency_key: str = "") -> Dict[str, Any]:
        return self._lifecycle("/pause", idempotency_key)

    def resume(self, idempotency_key: str = "") -> Dict[str, Any]:
        return self._lifecycle("/resume", idempotency_key)

    def _lifecycle(self, action: str, idempotency_key: str) -> Dict[str, Any]:
        d = self._http.json("POST", self._path(action), {}, idempotency_key=idempotency_key)
        if d.get("state"):
            self._update(d)
        return d

    def snapshot(self, idempotency_key: str = "") -> Snapshot:
        return self._http.json("POST", self._path("/snapshots"), {},
                               idempotency_key=idempotency_key)  # type: ignore[return-value]

    def mint_token(self, scopes: Sequence[str] = ("exec", "fs", "ports"), ttl_secs: int = 86400,
                   idempotency_key: str = "") -> str:
        """Mint a token that is valid for this sandbox only."""
        d = self._http.json("POST", self._path("/tokens"), {"scopes": list(scopes), "ttl_secs": ttl_secs},
                            idempotency_key=idempotency_key)
        return d["token"]

    def revoke_tokens(self, idempotency_key: str = "") -> None:
        """Revoke every token of this sandbox at once. It needs an API key. Tokens
        minted afterwards work; those of exposed ports are not affected."""
        self._http.request("DELETE", self._path("/tokens"), idempotency_key=idempotency_key)

    def destroy(self, idempotency_key: str = "") -> None:
        self._http.request("DELETE", self._path(), idempotency_key=idempotency_key)


def _pages(http: HTTP, path: str, field: str, params: Dict[str, Any], limit: Optional[int] = None,
           cursor_params: Sequence[str] = ("cursor",), page_size: int = PAGE_SIZE) -> Iterator[Dict[str, Any]]:
    """Yield rows from every page, up to `limit` rows in all."""
    cursor = ""
    remaining = limit
    while remaining is None or remaining > 0:
        size = page_size if remaining is None else min(page_size, remaining)
        d = http.json("GET", path + query(**{**params, "limit": size, **{name: cursor for name in cursor_params}}))
        rows = (d.get(field) or [])[:size]
        yield from rows
        if remaining is not None:
            remaining -= len(rows)
        following = d.get("next_cursor") or ""
        if not following:
            return
        if following == cursor:
            raise SandboxError(f"GET {path}: the server returned the same page twice")
        cursor = following


class SandboxesAPI:
    def __init__(self, http: HTTP):
        self._http = http

    def create(self, template_name: str = "", template_id: str = "", external_user_id: str = "",
               env: Optional[Dict[str, str]] = None, mem_mib: int = 0, vcpus: int = 0,
               ttl_idle_secs: int = 0, wait: bool = True, wait_timeout: float = 30.0,
               ttl_absolute_secs: int = 0, isolation: str = "", project_id: str = "",
               region: str = "", idempotency_key: str = "") -> Sandbox:
        """Create a sandbox and, unless wait=False, wait until it runs.

        `isolation` ("hv", "kernel" or "process") is a requirement: a sandbox
        that comes back with another tier is destroyed and SandboxError raised.
        """
        body = {
            "template_name": template_name, "template_id": template_id,
            "external_user_id": external_user_id, "env": env,
            "mem_mib": mem_mib, "vcpus": vcpus, "ttl_idle_secs": ttl_idle_secs,
            "ttl_absolute_secs": ttl_absolute_secs, "isolation": isolation,
            "project_id": project_id, "region": region,
        }
        d = self._http.json("POST", "/v1/sandboxes", {k: v for k, v in body.items() if v},
                            idempotency_key=idempotency_key)
        sb = Sandbox(self._http, d)
        if isolation and sb.isolation != isolation:
            cleanup = "it was destroyed"
            try:
                sb.destroy()
            except SubstrateError as e:
                cleanup = f"destroying it failed ({e}), so remove it yourself"
            raise SandboxError(f"asked for isolation {isolation!r} but sandbox {sb.id} "
                               f"has {sb.isolation or 'none reported'!r}; {cleanup}")
        if not wait or sb._reached(("running",)):
            return sb
        return sb.wait(timeout=wait_timeout)

    def get(self, sandbox_id: str) -> Sandbox:
        return Sandbox(self._http, self._http.json("GET", f"/v1/sandboxes/{segment(sandbox_id)}"))

    def iter(self, external_user_id: str = "", state: str = "", project_id: str = "",
             page_size: int = PAGE_SIZE) -> Iterator[Sandbox]:
        """Iterate over all matching sandboxes, one page at a time."""
        params = {"external_user_id": external_user_id, "state": state, "project_id": project_id}
        rows = _pages(self._http, "/v1/sandboxes", "sandboxes", params, page_size=page_size)
        return (Sandbox(self._http, s) for s in rows)

    def list(self, external_user_id: str = "", state: str = "", project_id: str = "") -> List[Sandbox]:
        """All matching sandboxes, however many pages that takes."""
        return [*self.iter(external_user_id, state, project_id)]


class TemplatesAPI:
    def __init__(self, http: HTTP):
        self._http = http

    def create(self, name: str, rootfs_path: str = "", mem_mib: int = 512, vcpus: int = 1,
               warm_cmd: str = "", image: str = "", kernel_path: str = "", project_id: str = "",
               idempotency_key: str = "") -> Template:
        """Register a template built on an image your operator published.

        rootfs_path and kernel_path name files on the host. Servers that
        manage images refuse them with 403 host_path_forbidden.
        """
        body = {"name": name, "image": image, "rootfs_path": rootfs_path, "kernel_path": kernel_path,
                "mem_mib": mem_mib, "vcpus": vcpus, "warm_cmd": warm_cmd, "project_id": project_id}
        return self._http.json("POST", "/v1/templates", {k: v for k, v in body.items() if v},
                               idempotency_key=idempotency_key)  # type: ignore[return-value]

    def list(self, project_id: str = "") -> List[Template]:
        return [*_pages(self._http, "/v1/templates", "templates",
                        {"project_id": project_id})]  # type: ignore[list-item]

    def delete(self, template_id: str) -> None:
        """Delete a template.

        Refused with 409 template_in_use while a sandbox made from it is not
        destroyed.
        """
        self._http.request("DELETE", f"/v1/templates/{segment(template_id)}")


class KeysAPI:
    """Project keys of your organisation. Needs an organisation key."""

    def __init__(self, http: HTTP):
        self._http = http

    def list(self) -> List[Dict[str, Any]]:
        return [*_pages(self._http, "/v1/keys", "keys", {})]

    def create(self, project_id: str, label: str = "",
               expires_at: Union[datetime.datetime, str, None] = None,
               idempotency_key: str = "") -> Dict[str, Any]:
        """Create a project key. Its secret, "key", cannot be read again."""
        body = {"project_id": project_id, "label": label, "expires_at": _rfc3339(expires_at)}
        return self._http.json("POST", "/v1/keys", {k: v for k, v in body.items() if v},
                               idempotency_key=idempotency_key)

    def revoke(self, key_id: str) -> None:
        self._http.request("DELETE", f"/v1/keys/{segment(key_id)}")


class Substrate:
    """Entry point: `Substrate(url, api_key)`.

    Use `Substrate.for_sandbox(url, token).sandbox(sandbox_id)` with a token
    from `Sandbox.mint_token()`.

    timeout      seconds to wait for each read from the server
    max_retries  automatic retries after connection errors, 429 and 502-504
    """

    def __init__(self, base_url: str = "http://localhost:8080", api_key: str = "", token: str = "",
                 timeout: float = 60.0, max_retries: int = 2):
        self._http = HTTP(base_url, api_key or token, timeout, max_retries)
        self.sandboxes = SandboxesAPI(self._http)
        self.templates = TemplatesAPI(self._http)
        self.keys = KeysAPI(self._http)

    @classmethod
    def for_sandbox(cls, base_url: str, token: str, **kwargs: Any) -> "Substrate":
        """A client that can reach exactly one sandbox, using its token."""
        return cls(base_url, token, **kwargs)

    def sandbox(self, sandbox_id: str) -> Sandbox:
        """A handle to a known sandbox, without asking the server about it."""
        return Sandbox(self._http, {"id": sandbox_id})

    def exec(self, exec_id: str) -> Exec:
        """A handle to an exec that was started earlier."""
        return Exec(self._http, exec_id)

    def events(self, sandbox_id: str = "", limit: Optional[int] = 100, type: str = "",
               after: Optional[Millis] = None) -> List[LifecycleEvent]:
        """Lifecycle events, at most `limit` of them (None for all)."""
        params = {"sandbox_id": sandbox_id, "type": type, "after": _millis(after)}
        return [*_pages(self._http, "/v1/events", "events", params, limit)]  # type: ignore[list-item]

    def usage(self, group_by: str = "external_user_id", from_: Optional[Millis] = None,
              to: Optional[Millis] = None, project_id: str = "") -> List[UsageRow]:
        """Usage per group. The server defaults to the last 30 days."""
        params = {"group_by": group_by, "from": _millis(from_), "to": _millis(to), "project_id": project_id}
        # /v1/usage took its cursor as "after" before cursors were unified.
        return [*_pages(self._http, "/v1/usage", "rows", params,
                        cursor_params=("cursor", "after"))]  # type: ignore[list-item]

    def invoice(self, from_: Union[datetime.datetime, str, None] = None,
                to: Union[datetime.datetime, str, None] = None) -> Invoice:
        """Price your own usage. Strings must be RFC 3339."""
        return self._http.json("GET", "/v1/usage/invoice"
                               + query(**{"from": _rfc3339(from_), "to": _rfc3339(to)}))  # type: ignore[return-value]

    def plan(self) -> Dict[str, Any]:
        """The plan your organisation is on now."""
        return self._http.json("GET", "/v1/plan")

    def egress(self) -> Dict[str, Any]:
        """Outbound traffic this calendar month (UTC) and its quota."""
        return self._http.json("GET", "/v1/usage/egress")


def _aware(t: datetime.datetime) -> datetime.datetime:
    if t.tzinfo is None:
        raise ValueError("pass a timezone-aware datetime, e.g. datetime.now(timezone.utc)")
    return t


def _millis(t: Optional[Millis]) -> Optional[int]:
    return int(_aware(t).timestamp() * 1000) if isinstance(t, datetime.datetime) else t


def _rfc3339(t: Union[datetime.datetime, str, None]) -> Optional[str]:
    if isinstance(t, datetime.datetime):
        return _aware(t).astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return t
