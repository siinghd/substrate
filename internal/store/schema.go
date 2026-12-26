package store

// Column types are BIGINT, not INTEGER, deliberately.
//
// Every timestamp here is UNIX MILLISECONDS (~1.79e12 today) and several
// counters are byte or microsecond totals. SQLite's INTEGER is 64-bit so this
// was invisible in every test -- but Postgres's INTEGER is int4, max 2.1e9, and
// the cell REQUIRES Postgres. Verified against postgres:16:
//
//	INSERT INTO probe VALUES (1787519693166);
//	ERROR:  integer out of range
//
// so cell mode could not store a single row. BIGINT is int8 on Postgres and
// takes INTEGER affinity on SQLite, so one schema serves both.
const baselineTables = `
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS orgs (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, created_at BIGINT NOT NULL);

CREATE TABLE IF NOT EXISTS projects (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL, name TEXT NOT NULL,
  max_sandboxes BIGINT NOT NULL DEFAULT 1000, created_at BIGINT NOT NULL);

CREATE TABLE IF NOT EXISTS api_keys (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL, project_id TEXT NOT NULL DEFAULT '',
  key_hash TEXT NOT NULL UNIQUE, kind TEXT NOT NULL,
  created_at BIGINT NOT NULL, revoked_at BIGINT);

CREATE TABLE IF NOT EXISTS templates (
  id TEXT PRIMARY KEY, project_id TEXT NOT NULL, name TEXT NOT NULL,
  rootfs_path TEXT NOT NULL DEFAULT '', rootfs_size BIGINT NOT NULL DEFAULT 0,
  kernel_path TEXT NOT NULL DEFAULT '',
  mem_mib BIGINT NOT NULL DEFAULT 512, vcpus BIGINT NOT NULL DEFAULT 1,
  net_policy TEXT NOT NULL DEFAULT '{}', warm_cmd TEXT NOT NULL DEFAULT '',
  created_at BIGINT NOT NULL);

CREATE TABLE IF NOT EXISTS sandboxes (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL, project_id TEXT NOT NULL,
  template_id TEXT NOT NULL DEFAULT '', external_user_id TEXT NOT NULL DEFAULT '',
  desired TEXT NOT NULL DEFAULT 'running', state TEXT NOT NULL, tier TEXT NOT NULL,
  node_id TEXT NOT NULL DEFAULT '',
  mem_mib BIGINT NOT NULL, vcpus BIGINT NOT NULL,
  env TEXT NOT NULL DEFAULT '{}',
  lineage_id TEXT NOT NULL DEFAULT '', pause_ref TEXT NOT NULL DEFAULT '',
  error TEXT NOT NULL DEFAULT '',
  ttl_idle_secs BIGINT NOT NULL DEFAULT 0, ttl_absolute_secs BIGINT NOT NULL DEFAULT 0,
  last_activity_ms BIGINT NOT NULL DEFAULT 0,
  created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL,
  started_at BIGINT, paused_at BIGINT,
  -- created_at + ttl_absolute_secs*1000, or 0 for "no absolute TTL".
  ttl_deadline_ms BIGINT NOT NULL DEFAULT 0);

CREATE TABLE IF NOT EXISTS ports (
  sandbox_id TEXT NOT NULL, port BIGINT NOT NULL, proto TEXT NOT NULL,
  public BIGINT NOT NULL, token TEXT NOT NULL,
  PRIMARY KEY (sandbox_id, port, proto));

CREATE TABLE IF NOT EXISTS execs (
  id TEXT PRIMARY KEY, sandbox_id TEXT NOT NULL, argv TEXT NOT NULL,
  state TEXT NOT NULL, exit_code BIGINT NOT NULL DEFAULT -1,
  tty BIGINT NOT NULL DEFAULT 0, log_path TEXT NOT NULL DEFAULT '',
  idempotency_key TEXT NOT NULL DEFAULT '',
  created_at BIGINT NOT NULL, finished_at BIGINT);

CREATE TABLE IF NOT EXISTS snapshots (
  id TEXT PRIMARY KEY, sandbox_id TEXT NOT NULL, kind TEXT NOT NULL,
  ref TEXT NOT NULL DEFAULT '', size_bytes BIGINT NOT NULL DEFAULT 0,
  shared BIGINT NOT NULL DEFAULT 0, lineage_id TEXT NOT NULL DEFAULT '',
  created_at BIGINT NOT NULL);

CREATE TABLE IF NOT EXISTS lineage_locks (
  lineage_id TEXT PRIMARY KEY, holder TEXT NOT NULL, acquired_ms BIGINT NOT NULL);

CREATE TABLE IF NOT EXISTS events (
  id TEXT PRIMARY KEY, ts BIGINT NOT NULL,
  org_id TEXT NOT NULL DEFAULT '', project_id TEXT NOT NULL DEFAULT '',
  sandbox_id TEXT NOT NULL DEFAULT '', type TEXT NOT NULL, data TEXT NOT NULL DEFAULT '');

CREATE TABLE IF NOT EXISTS idempotency (
  key TEXT NOT NULL, path TEXT NOT NULL, req_hash TEXT NOT NULL,
  status BIGINT NOT NULL, body TEXT NOT NULL, created_at BIGINT NOT NULL,
  PRIMARY KEY (key, path));

CREATE TABLE IF NOT EXISTS metric_snapshots (
  ts BIGINT NOT NULL, name TEXT NOT NULL, labels TEXT NOT NULL,
  count BIGINT NOT NULL, sum DOUBLE PRECISION NOT NULL,
  p50 DOUBLE PRECISION NOT NULL, p95 DOUBLE PRECISION NOT NULL, p99 DOUBLE PRECISION NOT NULL);

CREATE TABLE IF NOT EXISTS usage_samples (
  sandbox_id TEXT NOT NULL, ts BIGINT NOT NULL,
  cpu_us BIGINT NOT NULL, mem_peak_kb BIGINT NOT NULL,
  rx_bytes BIGINT NOT NULL, tx_bytes BIGINT NOT NULL,
  running BIGINT NOT NULL DEFAULT 0,
  external_user_id TEXT NOT NULL DEFAULT '', project_id TEXT NOT NULL DEFAULT '',
  -- Seconds of wall clock this sample accounts for. Billing MUST read this
  -- rather than assume a period: the rollup used to multiply the sample count
  -- by a hardcoded 60 while the sampler emitted every 15s, overstating
  -- running_seconds by exactly 4x on every invoice.
  interval_s BIGINT NOT NULL DEFAULT 15);
`

// baselineIndexes run after baselineColumns: several of them name a column that
// a database older than that column does not have yet. Creating them together
// with the tables made every such upgrade fail at boot.
const baselineIndexes = `
CREATE INDEX IF NOT EXISTS idx_projects_org ON projects(org_id);
CREATE INDEX IF NOT EXISTS idx_sb_project ON sandboxes(project_id);
CREATE INDEX IF NOT EXISTS idx_sb_extuser ON sandboxes(project_id, external_user_id);
CREATE INDEX IF NOT EXISTS idx_sb_state ON sandboxes(state);
CREATE INDEX IF NOT EXISTS idx_sb_org ON sandboxes(org_id);
-- List endpoints filter by tenant and order by created_at. With only the
-- single-column tenant index, SQLite matched the index and then SORTED every
-- matching row: a LIMIT 50 over a 100k-sandbox project cost 249ms. These make
-- the ORDER BY index-served, so the cost follows the LIMIT, not the table.
CREATE INDEX IF NOT EXISTS idx_sb_project_created ON sandboxes(project_id, created_at);
CREATE INDEX IF NOT EXISTS idx_sb_org_created ON sandboxes(org_id, created_at);
-- Quota checks count live sandboxes per project on EVERY create. Covering the
-- state column keeps that count inside the index instead of touching 100k rows.
CREATE INDEX IF NOT EXISTS idx_sb_project_state ON sandboxes(project_id, state);
CREATE INDEX IF NOT EXISTS idx_sb_extuser_state ON sandboxes(project_id, external_user_id, state);
-- The reconciler needs desired-state changes without scanning the table.
CREATE INDEX IF NOT EXISTS idx_sb_desired ON sandboxes(desired);
-- Absolute-TTL expiry must reach PAUSED sandboxes too (otherwise a TTL is
-- evadable by pausing first), but paused rows are the bulk of the table at the
-- design centre. Materialising the deadline makes that check one indexed range
-- scan instead of a predicate the planner cannot use.
CREATE INDEX IF NOT EXISTS idx_sb_ttl_deadline ON sandboxes(ttl_deadline_ms);
CREATE INDEX IF NOT EXISTS idx_execs_sb ON execs(sandbox_id);
CREATE INDEX IF NOT EXISTS idx_execs_idem ON execs(idempotency_key);
CREATE INDEX IF NOT EXISTS idx_snap_sb ON snapshots(sandbox_id);
CREATE INDEX IF NOT EXISTS idx_events_sb ON events(sandbox_id, ts);
CREATE INDEX IF NOT EXISTS idx_events_proj ON events(project_id, ts);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_idem_created ON idempotency(created_at);
CREATE INDEX IF NOT EXISTS idx_msnap_name_ts ON metric_snapshots(name, ts);
CREATE INDEX IF NOT EXISTS idx_msnap_ts ON metric_snapshots(ts);
CREATE INDEX IF NOT EXISTS idx_usage_ts ON usage_samples(ts);
CREATE INDEX IF NOT EXISTS idx_usage_grp ON usage_samples(project_id, external_user_id);
CREATE INDEX IF NOT EXISTS idx_usage_proj_ts ON usage_samples(project_id, ts);
`

// baselineColumns are the columns added to baselineTables after the first
// databases existed. CREATE TABLE IF NOT EXISTS never alters a table.
var baselineColumns = []column{
	{"usage_samples", "interval_s", "BIGINT NOT NULL DEFAULT 15"},
	{"sandboxes", "ttl_deadline_ms", "BIGINT NOT NULL DEFAULT 0"},
	{"orgs", "suspended_at", "BIGINT NOT NULL DEFAULT 0"},
	{"orgs", "suspend_reason", "TEXT NOT NULL DEFAULT ''"},
}

// migrations is the ordered, append-only history of the schema. Never edit an
// entry that has shipped: databases that already recorded it will not run it
// again.
//
// Every step is written so that running it twice is harmless. Databases from
// before schema_migrations existed carry no version, so migration 1 has to
// accept both an empty database and one that already has all of its objects.
var migrations = []migration{
	{
		id: 1, name: "baseline",
		tables:  baselineTables,
		columns: baselineColumns,
		backfills: []string{
			`UPDATE sandboxes SET ttl_deadline_ms = created_at + ttl_absolute_secs * 1000
			   WHERE ttl_absolute_secs > 0 AND ttl_deadline_ms = 0`,
		},
		indexes: baselineIndexes,
	},
	{
		id: 2, name: "usage ledger, plans, audit, images, idempotency claims",
		tables: `
-- Hourly usage per sandbox: the billing ledger. It is written in the same
-- transaction as the raw samples, so raw samples can expire within days while
-- invoices stay reproducible for as long as these rows are kept.
CREATE TABLE IF NOT EXISTS usage_hourly (
  sandbox_id TEXT NOT NULL, hour BIGINT NOT NULL,
  org_id TEXT NOT NULL DEFAULT '', project_id TEXT NOT NULL DEFAULT '',
  external_user_id TEXT NOT NULL DEFAULT '',
  cpu_us BIGINT NOT NULL, mem_kb_seconds BIGINT NOT NULL, mem_peak_kb BIGINT NOT NULL,
  rx_bytes BIGINT NOT NULL, tx_bytes BIGINT NOT NULL, running_s BIGINT NOT NULL,
  PRIMARY KEY (sandbox_id, hour));

-- period is 'YYYY-MM' in UTC. The *_at columns record that the once-per-period
-- event was emitted.
CREATE TABLE IF NOT EXISTS egress_usage (
  org_id TEXT NOT NULL, period TEXT NOT NULL, tx_bytes BIGINT NOT NULL,
  warned_at BIGINT NOT NULL DEFAULT 0, exceeded_at BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY (org_id, period));

-- A plan version is immutable, so an old invoice always re-renders the same.
CREATE TABLE IF NOT EXISTS plans (
  id TEXT NOT NULL, version BIGINT NOT NULL, name TEXT NOT NULL,
  currency TEXT NOT NULL, prices TEXT NOT NULL,
  included_cents BIGINT NOT NULL, minimum_cents BIGINT NOT NULL,
  egress_quota_bytes BIGINT NOT NULL DEFAULT 0, created_at BIGINT NOT NULL,
  PRIMARY KEY (id, version));

CREATE TABLE IF NOT EXISTS org_plans (
  org_id TEXT NOT NULL, plan_id TEXT NOT NULL, plan_version BIGINT NOT NULL,
  effective_from BIGINT NOT NULL,
  PRIMARY KEY (org_id, effective_from));

CREATE TABLE IF NOT EXISTS invoices (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL,
  period_start BIGINT NOT NULL, period_end BIGINT NOT NULL,
  status TEXT NOT NULL, body TEXT NOT NULL,
  provider_ref TEXT NOT NULL DEFAULT '', created_at BIGINT NOT NULL,
  UNIQUE (org_id, period_start));

CREATE TABLE IF NOT EXISTS audit_log (
  id TEXT PRIMARY KEY, ts BIGINT NOT NULL,
  actor TEXT NOT NULL, action TEXT NOT NULL,
  target_type TEXT NOT NULL, target_id TEXT NOT NULL,
  org_id TEXT NOT NULL DEFAULT '', request_id TEXT NOT NULL DEFAULT '',
  remote_ip TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '{}');

-- Host paths live only here and are written only by the operator; tenants
-- refer to an image by name.
CREATE TABLE IF NOT EXISTS images (
  id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE,
  rootfs_path TEXT NOT NULL, kernel_path TEXT NOT NULL DEFAULT '',
  created_at BIGINT NOT NULL);
`,
		// The node registry shares the cell's database. Owning its tables here
		// puts them under the migration lock and orders the org_id column before
		// the index on it; NewRegistry's own DDL then finds nothing to do.
		postgresTables: `
CREATE TABLE IF NOT EXISTS nodes (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL DEFAULT '', name TEXT NOT NULL,
  region TEXT NOT NULL DEFAULT 'local', tier TEXT NOT NULL DEFAULT 'hv',
  byo INTEGER NOT NULL DEFAULT 0,
  api_addr TEXT NOT NULL DEFAULT '',
  mem_total_mib INTEGER NOT NULL DEFAULT 0, mem_alloc_mib INTEGER NOT NULL DEFAULT 0,
  live_sandboxes INTEGER NOT NULL DEFAULT 0,
  snapshot_cache TEXT NOT NULL DEFAULT '[]',
  draining INTEGER NOT NULL DEFAULT 0,
  enrolled_at BIGINT NOT NULL, last_heartbeat_ms BIGINT NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS placements (
  sandbox_id TEXT PRIMARY KEY, node_id TEXT NOT NULL, placed_at BIGINT NOT NULL,
  org_id TEXT NOT NULL DEFAULT '');
`,
		columns: []column{
			{"usage_samples", "org_id", "TEXT NOT NULL DEFAULT ''"},
			{"orgs", "egress_quota_bytes", "BIGINT NOT NULL DEFAULT 0"},
			{"api_keys", "label", "TEXT NOT NULL DEFAULT ''"},
			{"api_keys", "expires_at", "BIGINT"},
			{"api_keys", "last_used_at", "BIGINT NOT NULL DEFAULT 0"},
			{"api_keys", "revoked_by", "TEXT NOT NULL DEFAULT ''"},
			{"templates", "image", "TEXT NOT NULL DEFAULT ''"},
			{"sandboxes", "disk_initialised", "BIGINT NOT NULL DEFAULT 0"},
			{"idempotency", "claim_token", "TEXT NOT NULL DEFAULT ''"},
			{"idempotency", "heartbeat_ms", "BIGINT NOT NULL DEFAULT 0"},
		},
		postgresColumns: []column{
			{"placements", "org_id", "TEXT NOT NULL DEFAULT ''"},
		},
		// A flush retried after a partial failure inserted its first rows twice.
		// They have to go before (sandbox_id, ts) can be unique.
		sqliteFixes: []string{
			`DELETE FROM usage_samples WHERE rowid NOT IN (
			   SELECT MIN(rowid) FROM usage_samples GROUP BY sandbox_id, ts)`,
		},
		postgresFixes: []string{
			`DELETE FROM usage_samples a USING usage_samples b
			   WHERE a.sandbox_id = b.sandbox_id AND a.ts = b.ts AND a.ctid > b.ctid`,
			// REAL is 4 bytes on Postgres: a sum of 123456789.125 read back as
			// 123456792.
			`ALTER TABLE metric_snapshots
			   ALTER COLUMN sum TYPE DOUBLE PRECISION, ALTER COLUMN p50 TYPE DOUBLE PRECISION,
			   ALTER COLUMN p95 TYPE DOUBLE PRECISION, ALTER COLUMN p99 TYPE DOUBLE PRECISION`,
		},
		backfills: []string{
			`UPDATE usage_samples SET org_id = COALESCE(
			     (SELECT p.org_id FROM projects p WHERE p.id = usage_samples.project_id),
			     (SELECT s.org_id FROM sandboxes s WHERE s.id = usage_samples.sandbox_id), '')
			   WHERE org_id = ''`,
			`INSERT INTO usage_hourly (sandbox_id, hour, org_id, project_id, external_user_id,
			     cpu_us, mem_kb_seconds, mem_peak_kb, rx_bytes, tx_bytes, running_s)
			   SELECT sandbox_id, (ts / 3600000) * 3600000, MAX(org_id), MAX(project_id), MAX(external_user_id),
			     SUM(cpu_us), SUM(CASE WHEN running = 1 THEN mem_peak_kb * interval_s ELSE 0 END), MAX(mem_peak_kb),
			     SUM(rx_bytes), SUM(tx_bytes), SUM(CASE WHEN running = 1 THEN interval_s ELSE 0 END)
			   FROM usage_samples WHERE 1 = 1
			   GROUP BY sandbox_id, (ts / 3600000) * 3600000
			   ON CONFLICT (sandbox_id, hour) DO NOTHING`,
			`UPDATE sandboxes SET disk_initialised = 1 WHERE started_at IS NOT NULL`,
		},
		indexes: `
CREATE UNIQUE INDEX IF NOT EXISTS idx_usage_sandbox_ts ON usage_samples(sandbox_id, ts);
CREATE INDEX IF NOT EXISTS idx_usage_org_ts ON usage_samples(org_id, ts);
CREATE INDEX IF NOT EXISTS idx_uh_project ON usage_hourly(project_id, hour);
CREATE INDEX IF NOT EXISTS idx_uh_org ON usage_hourly(org_id, hour);
CREATE INDEX IF NOT EXISTS idx_uh_hour ON usage_hourly(hour);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts, id);
CREATE INDEX IF NOT EXISTS idx_audit_org ON audit_log(org_id, ts, id);
CREATE INDEX IF NOT EXISTS idx_execs_created ON execs(created_at);
-- Listing pages on (created_at, id). With id missing from the index, rows that
-- share a timestamp had to be sorted on every page.
CREATE INDEX IF NOT EXISTS idx_sb_project_page ON sandboxes(project_id, created_at, id);
CREATE INDEX IF NOT EXISTS idx_sb_org_page ON sandboxes(org_id, created_at, id);
DROP INDEX IF EXISTS idx_sb_project_created;
DROP INDEX IF EXISTS idx_sb_org_created;
CREATE INDEX IF NOT EXISTS idx_events_proj_page ON events(project_id, ts, id);
CREATE INDEX IF NOT EXISTS idx_events_org_page ON events(org_id, ts, id);
DROP INDEX IF EXISTS idx_events_proj;
`,
		postgresIndexes: `
CREATE INDEX IF NOT EXISTS idx_placements_org ON placements(org_id);
`,
	},
	{
		id: 3, name: "sandbox token revocation, reversible suspension",
		columns: []column{
			{"sandboxes", "token_epoch", "BIGINT NOT NULL DEFAULT 0"},
		},
		// The reconciler looks up the paused sandboxes of suspended orgs on every
		// tick, and must not read every paused sandbox to find them.
		indexes: `CREATE INDEX IF NOT EXISTS idx_sb_org_state ON sandboxes(org_id, state);`,
	},
	{
		id: 4, name: "fleet: node identity, capacity reservations, shipping of usage and events",
		// Used only by the cell; see internal/cell.
		postgresTables: `
-- Tokens that let one machine join. Only the hash is stored. org_id is the
-- owner of the machine; empty means a node of the operator's shared fleet.
CREATE TABLE IF NOT EXISTS enroll_tokens (
  id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE,
  org_id TEXT NOT NULL DEFAULT '', node_id TEXT NOT NULL DEFAULT '',
  created_at BIGINT NOT NULL, expires_at BIGINT NOT NULL,
  used_at BIGINT NOT NULL DEFAULT 0, used_by TEXT NOT NULL DEFAULT '',
  -- Hash of the public key that used the token: the same machine may repeat a
  -- request whose answer it never saw, and nobody else can.
  used_key TEXT NOT NULL DEFAULT '');

CREATE TABLE IF NOT EXISTS exec_placements (
  exec_id TEXT PRIMARY KEY, sandbox_id TEXT NOT NULL, created_at BIGINT NOT NULL);
`,
		postgresColumns: []column{
			{"nodes", "status", "TEXT NOT NULL DEFAULT 'active'"},
			{"nodes", "credential_epoch", "BIGINT NOT NULL DEFAULT 0"},
			{"nodes", "mem_available_mib", "BIGINT NOT NULL DEFAULT -1"},
			{"nodes", "images", "TEXT NOT NULL DEFAULT '[]'"},
			{"nodes", "version", "TEXT NOT NULL DEFAULT ''"},

			{"placements", "project_id", "TEXT NOT NULL DEFAULT ''"},
			{"placements", "external_user_id", "TEXT NOT NULL DEFAULT ''"},
			{"placements", "mem_mib", "BIGINT NOT NULL DEFAULT 0"},
			{"placements", "state", "TEXT NOT NULL DEFAULT 'running'"},
			{"placements", "idem_key", "TEXT NOT NULL DEFAULT ''"},
			{"placements", "req_hash", "TEXT NOT NULL DEFAULT ''"},
			{"placements", "spec", "TEXT NOT NULL DEFAULT ''"},
			{"placements", "updated_at", "BIGINT NOT NULL DEFAULT 0"},
		},
		// A node keeps usage and events until its cell has them.
		columns: []column{
			{"usage_samples", "shipped", "BIGINT NOT NULL DEFAULT 0"},
			{"events", "shipped", "BIGINT NOT NULL DEFAULT 0"},
		},
		// Only nodes read these, and nodes run on SQLite.
		sqliteFixes: []string{
			`CREATE INDEX IF NOT EXISTS idx_usage_unshipped ON usage_samples(ts) WHERE shipped = 0`,
			`CREATE INDEX IF NOT EXISTS idx_events_unshipped ON events(ts) WHERE shipped = 0`,
		},
		postgresIndexes: `
CREATE INDEX IF NOT EXISTS idx_placements_node ON placements(node_id, state);
CREATE INDEX IF NOT EXISTS idx_placements_project ON placements(project_id, state);
CREATE UNIQUE INDEX IF NOT EXISTS idx_placements_idem ON placements(idem_key) WHERE idem_key <> '';
CREATE INDEX IF NOT EXISTS idx_exec_placements_sandbox ON exec_placements(sandbox_id);
`,
	},
	{
		id: 15, name: "history of the default price list",
		// The prices in the config file, from when each version applied. Without
		// it a changed file re-priced every month that had no invoice yet.
		tables: `
CREATE TABLE IF NOT EXISTS default_plans (
  version BIGINT PRIMARY KEY, effective_from BIGINT NOT NULL UNIQUE,
  id TEXT NOT NULL, name TEXT NOT NULL,
  currency TEXT NOT NULL, prices TEXT NOT NULL,
  included_cents BIGINT NOT NULL, minimum_cents BIGINT NOT NULL,
  created_at BIGINT NOT NULL);
`,
	},
	{
		id: 16, name: "listing the sandboxes of all organisations",
		// The operator's list pages on (created_at, id) without naming a tenant.
		indexes: `CREATE INDEX IF NOT EXISTS idx_sb_page ON sandboxes(created_at, id);
CREATE INDEX IF NOT EXISTS idx_sb_page_exists ON sandboxes(created_at, id) WHERE state <> 'destroyed';`,
	},
}
