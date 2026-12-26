# Observability

Every metric `substrate` exposes, what it answers, and the ones worth alerting
on. They are served in the Prometheus text format at `/metrics` on
`api.metrics_listen` (default `127.0.0.1:9090`), a listener of its own: the numbers
describe all tenants, so the public API must not serve them. All series are
namespaced `substrate_`. The standard Go runtime and process collectors are
also registered. The installed cell config uses port 9091 instead, so that a node can
run beside a cell. A test compares this page with the code, in both directions.

`noded` and the cell serve the same names. Those about sandboxes stay at zero on a
cell, and those of the [fleet](#fleet) on a node.

Percentile snapshots are additionally **persisted to the store** so latency can
be queried in SQL without a Prometheus deployment — see *Persisted ledger*.

## Label cardinality

Every label value in this system is a **fixed constant chosen by the code** —
tier names, driver operation names, HTTP methods, and matched route *patterns*
(never raw paths) - or a node id, which is as bounded as your fleet. Nothing a
tenant controls reaches a label. That is a
deliberate constraint: a sandbox id or a raw URL in a label is how a metrics
backend gets taken down by ordinary traffic.

---

## Sandbox lifecycle

| metric | type | labels | answers |
|---|---|---|---|
| `substrate_sandboxes_live` | gauge | — | How many machines are live on this node. |
| `substrate_sandboxes_start_failed` | gauge | - | Sandboxes the node has given up starting, after 8 attempts. They are in state `error`. All tiers. |
| `substrate_sandbox_starts_total` | counter | `tier`, `outcome` | Start **error rate** of the `kernel` and `hv` tiers; the `process` tier does not count here. A resume counts as a start. Without the `outcome` split a node whose runtime is broken serves failures at full rate with a flat success counter. |
| `substrate_sandbox_stops_total` | counter | `tier`, `reason` | Did it stop because we killed it (`killed`), did a pause stop it (`paused`), or did it die on its own (`exited`)? A rising `exited` is guests crashing or being OOM-killed. `kernel` and `hv` tiers. |
| `substrate_driver_errors_total` | counter | `tier`, `op` | Which driver operation is failing: `runsc_run`, `runsc_restore` (the memory of a paused sandbox was lost), `pause`, `adopt` (a sandbox could not be taken over after a crash of `noded` and lost its memory), `agent_connect`, `handshake`, `kill`, `delete`, `cgroup`, `prepare_template`, `disk`, `shim_not_static`, `pid_file` or `agent_auth_failed` on the `kernel` tier; `launch`, `boot`, `agent_connect`, `handshake`, `snapshot_load`, `resume`, `reseed`, `pause`, `kill` or `delete` on `hv`. |
| `substrate_agent_reconnects_total` | counter | `tier` | Guest agents that came back after a transport drop. **Recovery, not failure** — deliberately not in `driver_errors_total`, which is the series you alert on. A steady rate means connections are dropping; the sandboxes are surviving it. |
| `substrate_machine_starts_total` | counter | `kind` | Machine starts by `create` or `resume`. |
| `substrate_restores_total` | counter | — | Total machine starts. |

Three `driver_errors_total` values are worth naming because they are silent
otherwise:

- **`pid_file`** — the sentry pid could not be read. Usage is read from the
  sandbox's cgroup instead where possible; see
  `substrate_usage_samples_missing_total` for what could not be read at all.
- **`shim_not_static`** — the guest agent was built with cgo and cannot run in a
  tenant rootfs. Every create on that node will fail.
- **`agent_auth_failed`** — something inside a sandbox tried to impersonate its
  agent. One or two during a reconnect is possible; a sustained rate is a tenant
  probing the boundary.

## Latency

| metric | type | labels | answers |
|---|---|---|---|
| `substrate_restore_latency_ms` | histogram | — | End-to-end create/resume latency to a usable guest. The plan's target is **p50 ≤ 300 ms / p99 ≤ 1 s**. The `kernel` tier met it in a [development measurement](IMPLEMENTATION.md) of 15 starts of the driver alone; `hv` was never measured. |
| `substrate_stage_duration_seconds` | histogram | `operation`, `stage` | *Where* that time goes. For `operation="sandbox_create"` and `"sandbox_restore"` the stages are `stage_rootfs`, `attach_disk`, `vmm_spawn`, `agent_connect`, `guest_handshake`. `"sandbox_adopt"`, a take-over after a crash of `noded`, has the last two. `kernel` tier only. |

## What sandboxes use

Of all sandboxes of a node together, read every 15 seconds for billing.

| metric | type | labels | answers |
|---|---|---|---|
| `substrate_memory_promised_bytes` | gauge | — | Memory promised to sandboxes that run or start. At `substrate_memory_schedulable_bytes` the node refuses more with `node_full`. |
| `substrate_memory_schedulable_bytes` | gauge | — | Memory that may be promised, with overcommit. |
| `substrate_sandbox_memory_bytes` | gauge | — | Memory that running sandboxes really use. |
| `substrate_sandbox_cpu_seconds_total` | counter | — | CPU time of sandboxes. Its rate is the number of busy cores. |
| `substrate_sandbox_network_bytes_total` | counter | `direction` | Traffic of sandboxes, `received` or `sent`. Stays at zero on the `process` tier. |

## API surface

| metric | type | labels | answers |
|---|---|---|---|
| `substrate_http_requests_total` | counter | `method`, `route`, `status` | Throughput per route. `route` is the matched **pattern**, not the path. |
| `substrate_http_request_duration_seconds` | histogram | `method`, `route`, `status` | Request latency p50/p95/p99 per route. |
| `substrate_http_errors_total` | counter | — | 5xx rate. |
| `substrate_rate_limited_total` | counter | — | Requests rejected by the limiter. |
| `substrate_ratelimit_evictions_total` | counter | — | Limiter buckets evicted at the table cap. A sustained rise means **key churn** — someone cycling principals to dilute the table. |
| `substrate_idempotency_replays_total` | counter | — | Mutations served from the idempotency cache, i.e. client retries actually observed. |

## Reconciler

| metric | type | labels | answers |
|---|---|---|---|
| `substrate_reconcile_queue_depth` | gauge | — | Sandboxes waiting to converge. Sustained growth means the worker pool cannot keep up. |
| `substrate_reconcile_enqueue_deferred_total` | counter | — | Enqueues pushed to a later tick (queue full, or already in flight). |

## Billing and usage

The usage path is the one place where a silent failure costs money, so it is
instrumented at every step where a sample can be lost.

| metric | type | labels | answers |
|---|---|---|---|
| `substrate_usage_samples_pending` | gauge | — | Samples buffered in memory awaiting flush. |
| `substrate_usage_flush_errors_total` | counter | — | Failed ledger flushes — a store outage in progress. |
| `substrate_usage_samples_dropped_total` | counter | — | **Samples discarded because the buffer hit its cap.** Any non-zero value is unbilled usage. The buffer is bounded deliberately (an unbounded requeue OOM'd the node during a store outage, killing every sandbox on it over a database problem), so this counter is the cost of that trade and must be alerted on. |
| `substrate_usage_samples_missing_total` | counter | `tier` | Samples of live sandboxes recorded without CPU and memory, because neither could be read. Their time is billed, the rest is not. |
| `substrate_usage_net_read_errors_total` | counter | — | Failed reads of the network counters. The counters keep adding up, so the next good read catches up. |
| `substrate_metric_snapshots_persisted_total` | counter | — | Percentile rows written to the SQL ledger. |

## Abuse and quotas

What the rules are and what to do is in
[`OPERATING.md`](OPERATING.md#responding-to-abuse).

| metric | type | labels | answers |
|---|---|---|---|
| `substrate_abuse_signals_total` | counter | `rule` | Sandboxes that matched a rule: `cpu`, `egress` or `packets`. At most one a day for each sandbox and rule. |
| `substrate_abuse_suspensions_total` | counter | `outcome` | Automatic suspensions. Stays at zero: no rule may suspend yet. |
| `substrate_egress_blocked_sandboxes` | gauge | — | Sandboxes without network because their organisation used up its egress quota. |

## Storage and audit

| metric | type | labels | answers |
|---|---|---|---|
| `substrate_chunk_cache_bytes` | gauge | — | Always 0: nothing uses the chunk cache yet. |
| `substrate_events_dropped_total` | counter | — | Lifecycle **audit** events discarded (ring overflow or failed persist). Non-zero means the audit trail has holes. |

## Fleet

Exported by the cell, apart from the last one, which comes from each node.

| metric | type | labels | answers |
|---|---|---|---|
| `substrate_cell_nodes` | gauge | `status` | Nodes by status: `active`, `draining`, `down` (silent for a minute) or `lost` (given up). |
| `substrate_cell_node_heartbeat_age_seconds` | gauge | `node` | Seconds since a node was last heard of. Normally below 20. |
| `substrate_cell_sandboxes_lost_total` | counter | — | Sandboxes given up together with their node. |
| `substrate_cell_node_losses_withheld` | gauge | — | Nodes silent for longer than `cell.node_lost_after_mins` that are not given up, because most of the fleet is silent or was until just now. Should be 0. |
| `substrate_cell_node_records_dropped_total` | counter | `reason` | Usage samples and events of nodes that the cell did not store. The [runbook](#substratenoderecordsdropped) explains the reasons. |
| `substrate_cell_usage_after_loss_seconds_total` | counter | — | Seconds that sandboxes ran after they had been reported as lost. Not billed. |
| `substrate_cell_usage_after_invoice_seconds_total` | counter | — | Seconds of running time that arrived after the invoice of its month was written. **The next invoice charges it** as an adjustment, so do not bill it by hand. |
| `substrate_cell_cross_tenant_denied_total` | counter | — | Cell proxy requests refused because the caller does not own the sandbox. Should be ~0; a rise is either a broken client or someone enumerating ids. |
| `substrate_node_cell_heartbeat_timestamp_seconds` | gauge | — | On a node in mode `node`: when the cell last accepted a heartbeat, as a Unix time. 0 on every other. |

## Process

| metric | type | answers |
|---|---|---|
| `substrate_build_info` | gauge | Always 1. The `version` and `commit` labels say what is running. |
| `substrate_backup_ok` | gauge | 1 if the last database backup was written and read back, else 0. |
| `substrate_backup_enabled` | gauge | 1 if this process makes scheduled backups, 0 if they are turned off. |
| `substrate_backup_last_success_timestamp_seconds` | gauge | When a backup last succeeded, as a Unix time. |
| `substrate_runtime_goroutines` | gauge | Live goroutines. Monotonic growth is a leak — one per exec was a real defect. |
| `substrate_runtime_heap_bytes` | gauge | Heap in use. |

---

## Persisted ledger

Histogram percentiles are also written to the store on a schedule, so latency
trends are queryable in SQL without running Prometheus.

**Known limitation:** the persisted rows are **lifetime-cumulative** quantiles.
Cumulative percentiles are not differenceable — you cannot subtract two rows to
get "p95 during this window" — so the ledger shows the lifetime shape and will
be slow to reflect a regression. Prometheus is the accurate source for windowed
percentiles.

## Dashboard

[`deploy/grafana/substrate.json`](../deploy/grafana/substrate.json) is a Grafana
dashboard: sandboxes and start times, CPU, memory and network, errors, billing and
abuse, and the fleet. In Grafana choose *Dashboards*, *New*, *Import*, upload the file,
and pick your Prometheus at the top of the dashboard. It works with the scrape jobs
[below](#alerts). A test checks that every metric in it exists.

For what is running now, and to change something, use the [console](CONSOLE.md).

## Alerts

[`deploy/prometheus/substrate.rules.yml`](../deploy/prometheus/substrate.rules.yml)
holds a rule for each heading below. Load it with `rule_files`. The rules expect
scrape jobs whose name starts with `substrate`. For a Prometheus on the same machine:

```yaml
scrape_configs:
  - job_name: substrate-node
    static_configs: [{targets: ["127.0.0.1:9090"]}]
  - job_name: substrate-cell
    static_configs: [{targets: ["127.0.0.1:9091"]}]
```

`promtool` checks the file in CI, and a test checks the metric names. **No rule has
ever fired in a real deployment**, so treat the thresholds as a first guess.

### SubstrateUsageSamplesDropped

The usage buffer was full and samples were thrown away. That usage is lost and
will not be billed. The database was refusing writes for a long time: check free
space on the data volume and look for `usage` errors in the log.

### SubstrateUsageUnreadable

CPU and memory of a live sandbox cannot be read, so only its time is billed. Look
in the log for `usage` and `pid_file`. If it happens to every sandbox, the machine
lacks cgroup v2, or the installed `runsc` is not the version that
`tools/gvisor/fetch.sh` installs.

### SubstrateEgressUnreadable

The traffic counters in nftables cannot be read. Nothing is lost while they exist,
but quotas are not enforced and the traffic of a sandbox that ends meanwhile is not
billed. Check that nobody flushed the ruleset: `nft list ruleset | grep substrate`.

### SubstrateUsageFlushFailing

The database refuses usage. Nothing is lost yet; samples wait in memory
(`substrate_usage_samples_pending`) until the buffer is full. Fix the disk or the
database before `SubstrateUsageSamplesDropped` follows.

### SubstrateDown

Prometheus cannot scrape the process. Check `systemctl status` and the journal. A
node that refuses its config says so in the last lines.

### SubstrateStartsFailing

Tenants cannot start sandboxes, although the API answers. Break the errors down
by operation: `sum by (op) (rate(substrate_driver_errors_total[10m]))`. The label
values are explained [above](#sandbox-lifecycle).

### SubstrateSandboxesGivenUp

The node tried 8 times to start a sandbox and stopped. Its tenant sees state
`error`. Search the log for
`giving up on starting` and the lines before it. Resuming the sandbox tries again.

### SubstrateNodeDown

The cell has not heard from a node for a minute or more. Requests for its sandboxes
fail with `node_unavailable`. Fix the node or the network between them before
`cell.node_lost_after_mins` is over: after that its sandboxes are given up and
[destroyed](CELL.md#when-a-node-fails).

### SubstrateNodeCutOff

The same seen from the node: it runs, but its cell does not accept its heartbeats.
The log says why (`heartbeat failed`). Usual causes are the network, clocks that
differ by more than 10 seconds, or a node that was removed from the cell.

### SubstrateSandboxesLost

A node was given up, and its sandboxes with it. Their tenants have been told by a
`lost` event. Remove the node from the cell, or let it come back empty.

### SubstrateNodeLossesWithheld

Nodes have been silent for longer than `cell.node_lost_after_mins`, but so many at
once that the cell suspects what they share: the network, a proxy, or the address
they reach it on. It gives none of them up. Repair that first; once the nodes are
back they have 2 minutes to report. Machines that are really gone have to be removed
by hand, which [gives up their sandboxes](CELL.md#when-a-node-fails):
`subctl admin nodes remove --force`.

### SubstrateNodeRecordsDropped

The cell did not store some of what a node reported. The log has the node and the
reasons (`records of a node were dropped`):

| reason | meaning |
|---|---|
| `impossible_usage` | More than the sandbox can use, or dated in the future. Check the clock of the node. If the machine belongs to a customer, it may be reporting false usage. |
| `hourly_usage_limit`, `hourly_event_limit`, `too_many` | More records than a node ever has reason to send. |
| `old_usage`, `old_event` | Older than the cell takes; for usage see `limits.raw_usage_retention_days`. The node was cut off for too long, and the usage is not billed. |
| `bad_event` | Malformed, or larger than 4 KiB. |
| `usage_after_loss` | Usage of sandboxes after they were reported as lost. Expected when a lost node comes back. |

### SubstrateServerErrors

Find the route with
`sum by (route) (rate(substrate_http_requests_total{status=~"5.."}[10m]))`, then
search the log for it.

### SubstrateReconcileBacklog

Sandboxes are paused, stopped and expired late, so tenants are billed for longer
than they should be. Usually the host is out of CPU or disk throughput.

### SubstrateColdStartSlow

The median start is slower than the target. The stage breakdown in
`substrate_stage_duration_seconds` shows where the time goes.

### SubstrateVersionSkew

An upgrade was left unfinished. `count by (instance, version) (substrate_build_info)`
lists what runs where.

### SubstrateAgentAuthFailed

Something in a sandbox is trying to pose as its guest agent. The attempts are
refused. Find the sandbox in the log by `agent_auth_failed` and consider
[suspending the tenant](OPERATING.md#the-lever-suspension).

### SubstrateCrossTenantDenied

Someone keeps asking for sandboxes that belong to others. The requests are
refused. Either a client mixes up its keys, or somebody is guessing ids.

### SubstrateAbuseSignal

A sandbox matched one of the [abuse rules](OPERATING.md#what-raises-an-alarm). The
log names the sandbox and the organisation. Nothing was done about it.

### SubstrateAuditEventsDropped

The audit trail has holes from now on. The cause is almost always the same as for
`SubstrateUsageFlushFailing`.

### SubstrateBackupFailing

The last backup could not be written, or could not be read back. Check free space
in `backup.dir`, then the log.

This alert and the next one leave out instances whose scheduled backups are turned off
(`substrate_backup_enabled` is 0).

### SubstrateBackupStale

No backup has succeeded for two hours. Raise the limit in the rule if
`backup.interval_mins` is above 60. If the log shows no backup attempts at all,
restart the service.
