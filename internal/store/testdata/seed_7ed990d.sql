-- Data as 7ed990d would have written it. 1767225600000 is 2026-01-01T00:00:00Z.
INSERT INTO orgs (id, name, created_at) VALUES ('org_a', 'acme', 1767225600000), ('org_b', 'beta', 1767225600001);
INSERT INTO projects (id, org_id, name, max_sandboxes, created_at) VALUES ('prj_a', 'org_a', 'prod', 10, 1767225600000);
INSERT INTO api_keys (id, org_id, project_id, key_hash, kind, created_at) VALUES ('key_a', 'org_a', 'prj_a', 'hash-a', 'project', 1767225600000);
INSERT INTO templates (id, project_id, name, created_at) VALUES ('tpl_a', 'prj_a', 'base', 1767225600000);
INSERT INTO sandboxes (id, org_id, project_id, external_user_id, state, tier, mem_mib, vcpus, env, pause_ref, ttl_absolute_secs, created_at, updated_at, started_at) VALUES
  ('sb_started', 'org_a', 'prj_a', 'u1', 'paused', 'hv', 512, 1, '{"A":"b"}', '/p/mem|/p/snap', 60, 1767225600000, 1767225600000, 1767225601000),
  ('sb_never', 'org_a', 'prj_a', '', 'creating', 'hv', 512, 1, '{}', '', 0, 1767225600000, 1767225600000, NULL);
INSERT INTO idempotency (key, path, req_hash, status, body, created_at) VALUES ('k', '/v1/sandboxes', 'h', 201, '{"id":"sb_started"}', 1767225600000);
INSERT INTO metric_snapshots (ts, name, labels, count, sum, p50, p95, p99) VALUES (1767225600000, 'm', '{}', 1, 2.5, 0.5, 0.5, 0.5);
-- Two samples in the first hour, one in the second. The first was stored twice
-- by a retried flush; the last belongs to a project that no longer exists.
INSERT INTO usage_samples (sandbox_id, ts, cpu_us, mem_peak_kb, rx_bytes, tx_bytes, running, external_user_id, project_id) VALUES
  ('sb_started', 1767225615000, 1000000, 1048576, 0, 0, 1, 'u1', 'prj_a'),
  ('sb_started', 1767225615000, 1000000, 1048576, 0, 0, 1, 'u1', 'prj_a'),
  ('sb_started', 1767225630000, 2000000, 2097152, 0, 0, 1, 'u1', 'prj_a'),
  ('sb_started', 1767229215000, 4000000, 1048576, 0, 0, 1, 'u1', 'prj_a'),
  ('sb_gone', 1767225615000, 1000000, 1024, 0, 0, 1, '', 'prj_deleted');
