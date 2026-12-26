package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/substrate-sh/substrate/cmd/subctl/internal/substrate"
)

// The operator commands use their own credential, so that a tenant key in the
// environment is never sent to an admin route or the other way round. It has no
// flag: command lines end up in the shell history and in ps.
const adminKeyVar = "SUBSTRATE_ADMIN_KEY"

func (c *cli) admin(args []string) error {
	group := func(name string, verbs map[string]command) command {
		return func(args []string) error { return c.verb("admin "+name, args, verbs) }
	}
	return c.verb("admin", args, map[string]command{
		"orgs": group("orgs", map[string]command{
			"list":      c.adminList("admin orgs list", "/v1/admin/orgs", "orgs"),
			"create":    c.adminOrgsCreate,
			"suspend":   c.adminSuspend("admin orgs suspend", true),
			"unsuspend": c.adminSuspend("admin orgs unsuspend", false),
		}),
		"projects": group("projects", map[string]command{
			"list":   c.adminListOfOrg("admin projects list", "/v1/admin/projects", "projects"),
			"create": c.adminProjectsCreate,
		}),
		"keys": group("keys", map[string]command{
			"list":   c.adminListOfOrg("admin keys list", "/v1/admin/keys", "keys"),
			"create": c.adminKeysCreate,
			"revoke": c.adminByID("admin keys revoke", "KEY_ID", "DELETE", "/v1/admin/keys/%s", nil),
		}),
		"images": group("images", map[string]command{
			"list":   c.adminList("admin images list", "/v1/admin/images", "images"),
			"create": c.adminImagesCreate,
			"delete": c.adminByID("admin images delete", "IMAGE_ID", "DELETE", "/v1/admin/images/%s", nil),
		}),
		"plans": group("plans", map[string]command{
			"list":   c.adminList("admin plans list", "/v1/admin/plans", "plans"),
			"create": c.adminPlansCreate,
			"show":   c.adminByID("admin plans show", "ORG_ID", "GET", "/v1/admin/orgs/%s/plan", nil),
			"assign": c.adminPlansAssign,
		}),
		"quotas": group("quotas", map[string]command{"set": c.adminQuotasSet}),
		"audit":  c.adminAudit,
		"enroll-tokens": group("enroll-tokens", map[string]command{
			"list":   c.adminList("admin enroll-tokens list", "/v1/admin/enroll-tokens", "tokens"),
			"create": c.adminEnrollTokensCreate,
			"delete": c.adminByID("admin enroll-tokens delete", "TOKEN_ID", "DELETE", "/v1/admin/enroll-tokens/%s", nil),
		}),
		"nodes": group("nodes", map[string]command{
			"list":   c.adminList("admin nodes list", "/v1/admin/nodes", "nodes"),
			"drain":  c.adminByID("admin nodes drain", "NODE_ID", "POST", "/v1/admin/nodes/%s/drain", map[string]any{"draining": true}),
			"resume": c.adminByID("admin nodes resume", "NODE_ID", "POST", "/v1/admin/nodes/%s/drain", map[string]any{"draining": false}),
			"remove": c.adminNodesRemove,
		}),
	})
}

// ---- organisations, projects and keys ----

func (c *cli) adminOrgsCreate(args []string) error {
	fs := newFlags("admin orgs create")
	name := fs.String("name", "", "")
	if _, err := parse(fs, args, 0, 0, "--name N"); err != nil {
		return err
	}
	if *name == "" {
		return usagef("admin orgs create: --name is required")
	}
	return c.adminCall("POST", "/v1/admin/orgs", map[string]any{"name": *name})
}

func (c *cli) adminSuspend(name string, suspended bool) command {
	return func(args []string) error {
		fs := newFlags(name)
		body := map[string]any{"suspended": suspended}
		if suspended {
			fs.Func("reason", "", func(v string) error { body["reason"] = v; return nil })
		}
		pos, err := parse(fs, args, 1, 1, "ORG_ID")
		if err != nil {
			return err
		}
		path, err := idPath("/v1/admin/orgs/%s/suspend", pos[0])
		if err != nil {
			return err
		}
		return c.adminCall("POST", path, body)
	}
}

func (c *cli) adminProjectsCreate(args []string) error {
	fs := newFlags("admin projects create")
	org, name := fs.String("org", "", ""), fs.String("name", "", "")
	limit := fs.Int("max-sandboxes", 0, "")
	if _, err := parse(fs, args, 0, 0, "--org ORG_ID --name N [--max-sandboxes N]"); err != nil {
		return err
	}
	if *org == "" || *name == "" {
		return usagef("admin projects create: --org and --name are required")
	}
	return c.adminCall("POST", "/v1/admin/projects",
		map[string]any{"org_id": *org, "name": *name, "max_sandboxes": *limit})
}

func (c *cli) adminKeysCreate(args []string) error {
	fs := newFlags("admin keys create")
	org, project, label := fs.String("org", "", ""), fs.String("project", "", ""), fs.String("label", "", "")
	quiet := fs.Bool("quiet", false, "")
	var expires timeFlag
	fs.Var(&expires, "expires", "")
	if _, err := parse(fs, args, 0, 0, "--org ORG_ID [--project P] [--label L] [--expires TIME] [--quiet]"); err != nil {
		return err
	}
	if *org == "" {
		return usagef("admin keys create: --org is required")
	}
	// An empty --project, as from an unset shell variable, would otherwise make a
	// key for the whole organisation.
	if *project == "" && isSet(fs, "project") {
		return usagef("admin keys create: --project is empty; leave it out for a key to the whole organisation")
	}
	body := map[string]any{"org_id": *org, "project_id": *project}
	if *label != "" {
		body["label"] = *label
	}
	if !expires.IsZero() {
		body["expires_at"] = rfc3339(expires)
	}
	return c.adminMint("/v1/admin/keys", body, "key", *quiet)
}

// ---- images ----

func (c *cli) adminImagesCreate(args []string) error {
	fs := newFlags("admin images create")
	name, rootfs, kernel := fs.String("name", "", ""), fs.String("rootfs", "", ""), fs.String("kernel", "", "")
	if _, err := parse(fs, args, 0, 0, "--name N --rootfs PATH [--kernel PATH]"); err != nil {
		return err
	}
	if *name == "" || *rootfs == "" {
		return usagef("admin images create: --name and --rootfs are required")
	}
	return c.adminCall("POST", "/v1/admin/images",
		map[string]any{"name": *name, "rootfs_path": *rootfs, "kernel_path": *kernel})
}

// ---- plans and quotas ----

type price struct {
	Unit      string `json:"unit"`
	NanoCents int64  `json:"nano_cents"`
}

func (c *cli) adminPlansCreate(args []string) error {
	fs := newFlags("admin plans create")
	id, currency, name := fs.String("id", "", ""), fs.String("currency", "", ""), fs.String("name", "", "")
	included, minimum := fs.Int64("included-cents", 0, ""), fs.Int64("minimum-cents", 0, "")
	quota := fs.Int64("egress-quota-bytes", 0, "")
	prices := []price{}
	fs.Func("price", "", func(v string) error {
		unit, amount, _ := strings.Cut(v, "=")
		n, err := strconv.ParseInt(amount, 10, 64)
		if unit == "" || err != nil {
			return errors.New("want UNIT=NANO_CENTS, such as egress_gb=9000000000")
		}
		prices = append(prices, price{unit, n})
		return nil
	})
	if _, err := parse(fs, args, 0, 0, "--id ID --currency C [--price UNIT=NANO_CENTS]... [flags]"); err != nil {
		return err
	}
	if *id == "" || *currency == "" {
		return usagef("admin plans create: --id and --currency are required")
	}
	return c.adminCall("POST", "/v1/admin/plans", map[string]any{"id": *id, "name": *name, "currency": *currency,
		"prices": prices, "included_cents": *included, "minimum_cents": *minimum, "egress_quota_bytes": *quota})
}

func (c *cli) adminPlansAssign(args []string) error {
	fs := newFlags("admin plans assign")
	plan, version := fs.String("plan", "", ""), fs.Int("version", 0, "")
	var from timeFlag
	fs.Var(&from, "from", "")
	pos, err := parse(fs, args, 1, 1, "ORG_ID --plan ID [--version N] [--from TIME]")
	if err != nil {
		return err
	}
	if *plan == "" {
		return usagef("admin plans assign: --plan is required")
	}
	path, err := idPath("/v1/admin/orgs/%s/plan", pos[0])
	if err != nil {
		return err
	}
	body := map[string]any{"plan_id": *plan, "plan_version": *version}
	if !from.IsZero() {
		body["effective_from"] = rfc3339(from)
	}
	return c.adminCall("PUT", path, body)
}

func (c *cli) adminQuotasSet(args []string) error {
	fs := newFlags("admin quotas set")
	bytes := fs.Int64("egress-bytes", 0, "")
	pos, err := parse(fs, args, 1, 1, "ORG_ID --egress-bytes N")
	if err != nil {
		return err
	}
	// 0 has a meaning of its own, so leaving the flag out must not send it.
	if !isSet(fs, "egress-bytes") {
		return usagef("admin quotas set: --egress-bytes is required; 0 uses the plan's quota, -1 removes the limit")
	}
	path, err := idPath("/v1/admin/orgs/%s/quota", pos[0])
	if err != nil {
		return err
	}
	return c.adminCall("PUT", path, map[string]any{"egress_quota_bytes": *bytes})
}

// ---- audit log ----

func (c *cli) adminAudit(args []string) error {
	fs := newFlags("admin audit")
	org, limit := fs.String("org", "", ""), fs.Int("limit", 50, "")
	if _, err := parse(fs, args, 0, 0, "[--org ORG_ID] [--limit N]"); err != nil {
		return err
	}
	if *limit < 1 {
		return usagef("admin audit: --limit must be at least 1")
	}
	client, err := c.clientFor(adminKeyVar)
	if err != nil {
		return err
	}
	return c.list(client, "/v1/admin/audit", "entries", query("org_id", *org), *limit)
}

// ---- fleet ----

func (c *cli) adminEnrollTokensCreate(args []string) error {
	fs := newFlags("admin enroll-tokens create")
	org, node := fs.String("org", "", ""), fs.String("node", "", "")
	shared, quiet := fs.Bool("shared", false, ""), fs.Bool("quiet", false, "")
	ttl := fs.Int64("ttl", 0, "")
	if _, err := parse(fs, args, 0, 0, "--shared | --org ORG_ID [--node NODE_ID] [--ttl SECS] [--quiet]"); err != nil {
		return err
	}
	if (*org != "") == *shared {
		return usagef("admin enroll-tokens create: give either --shared, for your own fleet, or --org, for a customer's machine")
	}
	// Without its id the token would admit any machine, not only the one meant.
	if *node == "" && isSet(fs, "node") {
		return usagef("admin enroll-tokens create: --node is empty")
	}
	body := map[string]any{}
	if *shared {
		body["shared"] = true
	} else {
		body["org_id"] = *org
	}
	if *node != "" {
		body["node_id"] = *node
	}
	if isSet(fs, "ttl") {
		if *ttl < 1 {
			return usagef("admin enroll-tokens create: --ttl must be at least 1")
		}
		body["ttl_secs"] = *ttl
	}
	return c.adminMint("/v1/admin/enroll-tokens", body, "token", *quiet)
}

func (c *cli) adminNodesRemove(args []string) error {
	fs := newFlags("admin nodes remove")
	force := fs.Bool("force", false, "")
	pos, err := parse(fs, args, 1, 1, "NODE_ID [--force]")
	if err != nil {
		return err
	}
	path, err := idPath("/v1/admin/nodes/%s", pos[0])
	if err != nil {
		return err
	}
	if *force {
		path += "?force=true"
	}
	return c.adminCall("DELETE", path, nil)
}

// ---- shared ----

// adminList prints a list that takes no parameters.
func (c *cli) adminList(name, path, field string) command {
	return func(args []string) error {
		if _, err := parse(newFlags(name), args, 0, 0, ""); err != nil {
			return err
		}
		client, err := c.clientFor(adminKeyVar)
		if err != nil {
			return err
		}
		return c.list(client, path, field, url.Values{}, 0)
	}
}

func (c *cli) adminListOfOrg(name, path, field string) command {
	return func(args []string) error {
		fs := newFlags(name)
		org := fs.String("org", "", "")
		if _, err := parse(fs, args, 0, 0, "--org ORG_ID"); err != nil {
			return err
		}
		if *org == "" {
			return usagef("%s: --org is required", name)
		}
		client, err := c.clientFor(adminKeyVar)
		if err != nil {
			return err
		}
		return c.list(client, path, field, query("org_id", *org), 0)
	}
}

// adminByID is a command whose only argument is an id. path has a %s for it.
func (c *cli) adminByID(name, want, method, path string, body any) command {
	return func(args []string) error {
		pos, err := parse(newFlags(name), args, 1, 1, want)
		if err != nil {
			return err
		}
		full, err := idPath(path, pos[0])
		if err != nil {
			return err
		}
		return c.adminCall(method, full, body)
	}
}

func idPath(format, id string) (string, error) {
	escaped, err := substrate.EscapeID(id)
	if err != nil {
		return "", usagef("%v", err)
	}
	return fmt.Sprintf(format, escaped), nil
}

func (c *cli) adminCall(method, path string, body any) error {
	raw, err := c.adminSend(method, path, body)
	if err != nil {
		return err
	}
	return c.print(raw)
}

// adminMint creates a credential. The server never shows the secret again, so
// it goes to stdout and nowhere else; quiet leaves out everything around it.
func (c *cli) adminMint(path string, body any, field string, quiet bool) error {
	raw, err := c.adminSend("POST", path, body)
	if err != nil {
		return err
	}
	if !quiet {
		return c.print(raw)
	}
	var answer map[string]any
	if err := json.Unmarshal(raw, &answer); err != nil {
		return fmt.Errorf("POST %s: unreadable answer: %w", path, err)
	}
	secret, _ := answer[field].(string)
	if secret == "" {
		return fmt.Errorf("POST %s: the answer has no %s", path, field)
	}
	_, err = fmt.Fprintln(c.stdout, secret)
	return err
}

// adminSend does not mark the request Replayable: not every admin route
// deduplicates, and a blind retry could mint a second key that nobody has seen.
func (c *cli) adminSend(method, path string, body any) (json.RawMessage, error) {
	client, err := c.clientFor(adminKeyVar)
	if err != nil {
		return nil, err
	}
	return client.Do(c.ctx, substrate.Request{Method: method, Path: path, Body: body})
}
