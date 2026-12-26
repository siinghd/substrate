# SGP/1 — Substrate Guest Protocol v1

The only contract between `noded` (host) and the guest agent. Transport-agnostic:
the identical bytes run over a Firecracker **vsock**, a unix socket, or TCP.

There are **two** guest agents speaking it, and they must stay byte-compatible
and behave alike:

| agent | language | tiers | transport |
|---|---|---|---|
| `guestd` | Rust | `hv` (Firecracker) | vsock, guest CID port 5000 |
| `substrate-shim` | Go | `kernel` (gVisor), `process` | unix socket |

One suite, `internal/vmm/conformance`, runs against both. It builds the shim
itself and takes guestd from `SUBSTRATE_GUESTD_BIN`; without it that half is
skipped. This builds guestd and runs both:

```sh
make guest-conformance
```

Tables both agents are unit-tested with (frame bytes, signal names, loopback
filtering) are in `internal/proto/testdata/`.

## Transports and who connects

Two directions, and the difference is not cosmetic:

**Guest listens, host connects** — vsock (`hv`) and `substrate-shim --unix`
(`process`). The agent binds and waits. It listens on nothing else: no IP, no
port, unreachable from guest network space.

**Host listens, guest dials out** — `substrate-shim --connect` (`kernel`).
Required under gVisor: a unix socket *bound inside* the sandbox lives in the
sentry's own VFS and the gofer does not propagate it, so the host sees an empty
directory while the sandbox sees its own socket. Verified directly:

```
host:    ls /…/sock/  -> (empty)
sandbox: ls /sock/    -> srw------- agent.sock
```

The host therefore creates the socket before the sandbox starts (which also
removes the "agent dialled too early" race) and the agent connects out.

### The agent survives its connection

On the dial-out transport the agent is the sandbox's **PID 1**. It serves a
connection, and when that connection ends it **reconnects** rather than exiting.
It used to exit, which meant any transport error — a mux desync, a slow reader,
an unclean host exit — destroyed the sandbox and everything written into it.

It dials for **10 minutes**, at first every 20 ms and later four times a second, and
then exits, which ends the sandbox. A `noded` that crashed and is back by then puts a
new socket in the same place and takes the sandbox over.

Running execs still die with their connection; there is no reattach. What
survives a reconnect is the sandbox, its filesystem, and processes an earlier,
finished exec left in the background.

On the listen transports the agent accepts a new connection at any time, also
while an old one is still open: the host dials again once it has given up on a
connection, which the agent may not have noticed yet.

### The process tier's agent dies with its owner

With `--exit-with-owner` the agent treats EOF on its own stdin as the death of
the node agent, kills every process descended from it, and exits. The node agent
holds the other end of that pipe and never writes to it. Only the process tier
uses this: there, no VM or container would stop the processes otherwise.

### Agent authentication (dial-out only)

Because the host keeps its listener open for the whole life of the sandbox, and
that socket is bind-mounted **into** the sandbox, anything running inside can
dial it. An accepted impostor answers on the sandbox's behalf — including
reporting the CPU and memory that usage is billed from.

So on this transport the agent proves its identity:

1. The host writes a 32-byte random token, hex encoded, mode `0600`, into the
   sandbox's own socket directory before the container starts.
2. The agent reads it and **unlinks it** before serving anything. It is PID 1 and
   the OCI spec starts nothing else, so no guest code can exist in that window.
   A failed unlink is fatal — a token the tenant can read is worse than no
   sandbox.
3. Every connection, initial and reconnect, carries it in `Hello.token`.
4. The host compares in constant time and drops the connection on mismatch. A
   rejected connection does **not** end the host's re-accept wait, or forging one
   would be a reliable way for a tenant to kill its own sandbox.
5. The host keeps the token for as long as the sandbox runs or is paused, in files
   that only root can read and no sandbox can see. A `noded` that takes a sandbox over
   recognises its agent by it.

The token is **never** passed in argv or the environment: both are readable from
inside via `/proc/1`. Only the token's *path* appears there.

Agents on the listen transports do not send a token, and the host requires one
only when it issued one — so `guestd` is unaffected.

## Mux framing

Little-endian. Header is 13 bytes:

```
offset size field
0      4    stream_id  u32   (0 reserved; initiator: host uses odd ids, guest even)
4      1    flags      u8    bit0 SYN (open stream), bit1 FIN (close write side),
                             bit2 BINARY (payload is raw bytes, not JSON)
5      1    op         u8    message type (below)
6      4    length     u32   payload length; hard cap 1 MiB (1_048_576)
10     3    reserved   must be zero
```

Header is 13 bytes total.

Payload follows when length > 0.

Stream lifecycle: the first frame on a stream MUST carry SYN and the request op.
Responses reuse the stream id. FIN, on a frame of any op, ends the sender's data;
a FIN with nothing else to say uses PING and no payload. A stream is reaped when
**both** sides have sent FIN, so each side must send exactly one on every stream,
including streams it did not open.

FIN is a half-close. The other direction stays open, and the side that sent FIN
may still send control frames: `EXEC_SIGNAL` and `EXEC_RESIZE` on an exec stream
are valid until the agent has sent `EXEC_EXIT`. An agent must therefore not
forget a stream, or take the host for gone, on FIN alone.

## Ops

| op | name        | direction | payload |
|----|-------------|-----------|---------|
| 0  | PING        | both      | empty; reply PONG |
| 1  | PONG        | both      | empty |
| 2  | HELLO       | g→h       | JSON Hello — first frame on every connection |
| 3  | EXEC_REQ    | h→g       | JSON ExecRequest |
| 4  | EXEC_DATA   | both      | BINARY: one tag byte, then raw bytes (see *Exec streams*). Non-binary, g→h only: JSON ExecDataMeta |
| 5  | EXEC_EXIT   | g→h       | JSON ExecExit `{exec_id, code, killed}` then FIN |
| 6  | EXEC_SIGNAL | h→g       | JSON ExecSignal `{exec_id, signal}` (kill = signal "KILL"), on the exec's stream; opening a stream of its own with it is the fallback when that one is lost |
| 7  | FS_REQ      | h→g       | JSON FsRequest (+ optional BINARY FS_DATA frames from host for writes) |
| 8  | FS_DATA     | both      | BINARY raw file bytes |
| 9  | FS_RESP     | g→h       | JSON FsResponse (+ optional BINARY FS_DATA frames for reads), then FIN |
| 10 | PORTS       | g→h       | JSON PortsAnnounce `{ports:[{port,proto}]}` — re-announced after every resume |
| 11 | METRICS     | g→h       | JSON GuestMetrics (advisory only; billing uses host cgroups) |
| 12 | RESEED      | h→g       | JSON Reseed — sent once after every restore before traffic |
| 13 | RESEED_ACK  | g→h       | JSON ReseedAck; `error` set means the guest must not be used |
| 14 | EXEC_RESIZE | h→g       | JSON ExecResize `{exec_id, rows, cols}` |
| 15 | TIME_SYNC   | h→g       | JSON TimeSync, sent after HELLO to agents with `timesync`; no reply but FIN |

## Exec streams

Byte 0 of every BINARY `EXEC_DATA` payload is a tag; the data starts at byte 1:

| tag | direction | data |
|-----|-----------|------|
| 0   | h→g       | stdin |
| 1   | g→h       | stdout; for a tty exec, all output |
| 2   | g→h       | stderr, and the agent's own message when the process cannot be started |

`internal/proto/testdata/exec_frames.json` has example frames.

**Exit.** `EXEC_EXIT` is the agent's last frame, with FIN, after all output.
`code` is the exit status, or 128+n with `killed: true` for a process ended by
signal n; 126 when it could not be started and 125 for a malformed request. A
background process that keeps the output open does not hold up the exit for ever:
after 2 s, output that has been quiet for 100 ms counts as complete, and 30 s is
the limit.

**End of input.** The host closes stdin with FIN. The agent finishes writing what
is queued, then closes the pipe; for a tty it types ^D instead.

**Flow control.** The agent must never block on a process that does not read,
since signals arrive on the same stream. It queues up to 1 MiB of stdin per exec
and reports progress in ExecDataMeta with `fd: "in"`: `bytes` is the total the
process has taken so far, `error` means it takes no more. The host keeps
sent − consumed within 1 MiB and refuses further input itself. Agents that do
this advertise `stdin_flow`.

**Signals** are named with or without `SIG`, or given as a number 1–64, and go to
the exec's whole process group. An unknown name means TERM.

## Versions and features

`Hello.proto` must be 1; the host refuses any other version before it sends
anything. Later additions are announced in `Hello.features`, and the host uses
them only when they are there, because an agent restored from a snapshot can be
older than the node:

| feature | meaning |
|---------|---------|
| `stdin_close` | FIN on an exec stream is end of input. Without it the host refuses to close stdin: older guestd builds killed the process |
| `stdin_flow` | stdin progress reports, as above |
| `timesync` | handles TIME_SYNC and `Reseed.host_unix_nanos` |
| `reseed_entropy` | feeds `Reseed.entropy` to the kernel RNG |

The last two are only for an agent that owns its kernel, so `substrate-shim` never
has them: its clock and RNG are the host's.

## Reseed

In this order, stopping at the first failure:

1. set the clock to `host_unix_nanos`;
2. add `entropy` to the kernel RNG and force it to reseed. The RNG was frozen in
   the snapshot, so everything random has to come after this;
3. write a new `/etc/machine-id`;
4. if the image has ssh host keys, make new ones and then replace the old;
5. replace systemd's random seed (guestd only) and write the generation id to
   `/run/substrate/vmgenid`.

Any failure is reported in `ReseedAck.error`. The host also refuses an ack whose
`machine_id` is not 32 hex digits, which is how older agents reported one.

TIME_SYNC corrects the clock on every other new connection, if it is off by more
than a second.

## Files

- A write takes effect only once the host's FIN has arrived and, if `length` is
  given, the payload has exactly that size. A dropped connection leaves the file
  as it was.
- It replaces the file atomically. `mode` is for files that are created; an
  existing file keeps its mode and owner, and a symlink is written through.
- `remove` removes a symlink itself, and fails if there is nothing to remove.
- `list` is sorted by name and has at most 2000 entries.

## Message schemas (JSON)

```json
Hello         {"proto":1,"agent":"guestd","version":"1.0.0","boot_id":"...","features":["exec","fs","pty","reseed","stdin_close","stdin_flow"]}
              // optional: "token":"<64 hex chars>" — REQUIRED on the dial-out
              // transport, omitted entirely elsewhere. See Agent authentication.
ExecRequest   {"exec_id":"e-...","argv":["bash","-lc","make"],"cwd":"/workspace","env":{"K":"v"},
               "tty":false,"rows":24,"cols":80,"user":"root"}
ExecExit      {"exec_id":"e-...","code":0,"killed":false}
ExecDataMeta  {"exec_id":"e-...","fd":"out|err|in","eof":true,"bytes":4096,"error":"broken pipe"}
FsRequest     {"op":"read|write|list|remove|mkdir|stat","path":"/abs/path","offset":0,
               "length":0,"mode":420,"append":false}
FsResponse    {"ok":true,"error":"","size":123,"entries":[{"name":"x","size":1,"dir":false}]}
PortsAnnounce {"ports":[{"port":3000,"proto":"tcp"}]}
GuestMetrics  {"mem_total_kb":512000,"mem_avail_kb":210000,"load1":13,"pids":42,"uptime_s":3600}
Reseed        {"vmgenid":"8f3b...","entropy":"<128 hex digits>","host_unix_nanos":1767225600000000000}
ReseedAck     {"machine_id":"<32 hex digits>","ssh_fingerprint":"SHA256:...","error":""}
TimeSync      {"host_unix_nanos":1767225600000000000}
```

## Rules

- Every frame from the guest is length-checked and schema-validated by the host;
  the guest is hostile the moment user code runs.
- Bulk data never rides inside JSON; it uses BINARY frames (no base64 tax).
- One logical operation per stream; no cross-stream ordering guarantees except
  that a stream's response follows its request.
- Either side may PING; missing PONG within 10s marks the connection dead.
- A frame that would exceed the 1 MiB cap is refused by the sender before any of
  it is written. After a partial write the connection is closed: there is no way
  to resynchronise.
- PORTS is sent on every connection and whenever the set changes, checked every
  2 s. Listeners on loopback only (127.0.0.0/8, ::1, ::ffff:127.0.0.0/104) are
  left out.
