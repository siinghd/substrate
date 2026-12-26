package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/substrate-sh/substrate/cmd/subctl/internal/substrate"
)

func sorted(names []string) string {
	slices.Sort(names)
	return strings.Join(names, ", ")
}

// list prints all rows of a list route under the envelope the API uses.
func (c *cli) list(client *substrate.Client, path, field string, q url.Values, limit int) error {
	rows, err := client.ListAll(c.ctx, path, field, q, limit)
	if err != nil {
		return err
	}
	return c.print(map[string]any{field: rows})
}

// query builds parameters from name, value pairs, leaving out empty values.
func query(pairs ...string) url.Values {
	q := url.Values{}
	for i := 0; i < len(pairs); i += 2 {
		if pairs[i+1] != "" {
			q.Set(pairs[i], pairs[i+1])
		}
	}
	return q
}

// timeFlag parses RFC 3339, and rejects anything else before it is sent: the
// server ignores a time it cannot read and would answer for another period.
type timeFlag struct{ time.Time }

func (t *timeFlag) String() string { return "" }
func (t *timeFlag) Set(v string) error {
	parsed, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return errors.New("want RFC 3339, such as 2026-01-31T00:00:00Z")
	}
	t.Time = parsed
	return nil
}

// ---- sandboxes ----

func (c *cli) sandboxesList(args []string) error {
	fs := newFlags("sandboxes list")
	user, state, project := fs.String("user", "", ""), fs.String("state", "", ""), fs.String("project", "", "")
	if _, err := parse(fs, args, 0, 0, "[--user U] [--state S] [--project P]"); err != nil {
		return err
	}
	client, err := c.client()
	if err != nil {
		return err
	}
	return c.list(client, "/v1/sandboxes", "sandboxes",
		query("external_user_id", *user, "state", *state, "project_id", *project), 0)
}

func (c *cli) sandboxesCreate(args []string) error {
	fs := newFlags("sandboxes create")
	o := substrate.CreateOptions{Env: map[string]string{}}
	fs.StringVar(&o.TemplateName, "template", "", "")
	fs.StringVar(&o.TemplateID, "template-id", "", "")
	fs.StringVar(&o.ExternalUserID, "user", "", "")
	fs.Var(envFlag(o.Env), "env", "")
	fs.StringVar(&o.Isolation, "isolation", "", "")
	fs.IntVar(&o.MemMiB, "mem-mib", 0, "")
	fs.IntVar(&o.VCPUs, "vcpus", 0, "")
	fs.IntVar(&o.TTLIdleSecs, "ttl-idle", 0, "")
	fs.IntVar(&o.TTLAbsoluteSecs, "ttl-absolute", 0, "")
	fs.StringVar(&o.ProjectID, "project", "", "")
	fs.StringVar(&o.Region, "region", "", "")
	fs.BoolVar(&o.NoWait, "no-wait", false, "")
	fs.DurationVar(&o.WaitTimeout, "wait-timeout", 30*time.Second, "")
	fs.StringVar(&o.IdempotencyKey, "idempotency-key", "", "")
	if _, err := parse(fs, args, 0, 0, "--template T [flags]"); err != nil {
		return err
	}
	if o.TemplateName == "" && o.TemplateID == "" {
		return usagef("sandboxes create: --template is required")
	}
	client, err := c.client()
	if err != nil {
		return err
	}
	sb, err := client.Sandboxes().Create(c.ctx, o)
	if err != nil {
		return err
	}
	return c.print(sb.Raw)
}

func (c *cli) sandboxesGet(args []string) error {
	return c.request("sandboxes get", args, "ID", "GET", func(id string) string { return "/v1/sandboxes/" + id }, nil)
}

func (c *cli) sandboxesDestroy(args []string) error {
	return c.request("sandboxes destroy", args, "ID", "DELETE", func(id string) string { return "/v1/sandboxes/" + id }, nil)
}

func (c *cli) sandboxAction(action string) command {
	return func(args []string) error {
		return c.request("sandboxes "+strings.TrimSuffix(action, "s"), args, "ID", "POST",
			func(id string) string { return "/v1/sandboxes/" + id + "/" + action }, map[string]any{})
	}
}

// request is a command that takes one id, makes one call and prints the answer.
func (c *cli) request(name string, args []string, want, method string, path func(id string) string, body any) error {
	fs := newFlags(name)
	key := new(string)
	if method != "GET" {
		key = idempotencyFlag(fs)
	}
	pos, err := parse(fs, args, 1, 1, want)
	if err != nil {
		return err
	}
	return c.call(method, path, pos[0], body, *key)
}

// call sends one request to a tenant route that has an id in its path, and
// prints the answer. All of those deduplicate by idempotency key.
func (c *cli) call(method string, path func(id string) string, id string, body any, key string) error {
	client, err := c.client()
	if err != nil {
		return err
	}
	escaped, err := substrate.EscapeID(id)
	if err != nil {
		return usagef("%v", err)
	}
	raw, err := client.Do(c.ctx, substrate.Request{Method: method, Path: path(escaped), Body: body,
		IdempotencyKey: key, Replayable: true})
	if err != nil {
		return err
	}
	return c.print(raw)
}

// ---- exec ----

const (
	exitTimeout     = 124 // as timeout(1)
	exitFailure     = 125 // as docker exec: the tool failed, not the command
	exitInterrupted = 130
	exitKilled      = 137
)

func (c *cli) exec(args []string) error {
	err := c.runExec(args)
	var exit exitError
	if err == nil || errors.As(err, &exit) {
		return err
	}
	// Scripts must be able to tell "the command failed" from "it never ran".
	var wrong usageError
	if errors.As(err, &wrong) {
		err = fmt.Errorf("%w\nusage: subctl exec [flags] ID -- CMD [ARG...]", err)
	}
	return exitError{exitFailure, err}
}

func (c *cli) runExec(args []string) error {
	fs := newFlags("exec")
	env := map[string]string{}
	o := substrate.ExecOptions{Env: env, DiscardOutput: true, OnOutput: func(b []byte) error {
		_, err := c.stdout.Write(b)
		return err
	}}
	var interactive bool
	fs.BoolVar(&interactive, "i", false, "")
	fs.BoolVar(&interactive, "stdin", false, "")
	fs.StringVar(&o.Cwd, "cwd", "", "")
	fs.Var(envFlag(env), "env", "")
	fs.BoolVar(&o.TTY, "tty", false, "")
	fs.DurationVar(&o.Timeout, "timeout", 0, "")
	fs.StringVar(&o.IdempotencyKey, "idempotency-key", "", "")
	// Flags may stand on either side of the id, but everything from the
	// command onwards belongs to the command.
	if err := fs.Parse(args); err != nil {
		return usagef("%v", err)
	}
	id := fs.Arg(0)
	if id == "" {
		return usagef("which sandbox?")
	}
	if err := fs.Parse(fs.Args()[1:]); err != nil {
		return usagef("%v", err)
	}
	argv := fs.Args()
	if len(argv) == 0 {
		return usagef("no command given")
	}
	client, err := c.client()
	if err != nil {
		return err
	}
	// Without -i the command sees end of input at once instead of waiting for
	// input that can never come.
	o.Stdin = strings.NewReader("")
	if interactive {
		o.Stdin = c.stdin
	}

	process, err := client.StartExec(c.ctx, id, argv, o)
	if err != nil {
		return err
	}
	res, err := process.Wait(c.ctx, o)
	var timeout *substrate.ExecTimeoutError
	switch {
	case c.ctx.Err() != nil:
		// Interrupting subctl means stopping the command, as it would locally.
		if killErr := killDetached(process); killErr != nil {
			return exitError{exitInterrupted, fmt.Errorf("interrupted; could not kill %s: %w", process.ID, killErr)}
		}
		return exitError{exitInterrupted, fmt.Errorf("interrupted; killed %s", process.ID)}
	case errors.As(err, &timeout):
		return exitError{exitTimeout, err}
	case err != nil:
		return fmt.Errorf("lost track of %s, which may still be running: %w", process.ID, err)
	}
	return exitStatus(res)
}

// killDetached kills after c.ctx was cancelled, so it needs its own context.
func killDetached(process *substrate.Exec) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return process.Kill(ctx)
}

// exitStatus turns a finished exec into subctl's own exit status. It must not
// be 0 unless the command exited by itself with 0.
func exitStatus(res *substrate.ExecResult) error {
	code := res.ExitCode
	valid := code >= 1 && code <= 255
	switch {
	case res.OK():
		return nil
	case valid:
		return exitError{code: code}
	case res.State == "killed":
		return exitError{exitKilled, fmt.Errorf("%s was killed", res.ExecID)}
	default:
		return exitError{exitFailure, fmt.Errorf("%s %s with exit code %d", res.ExecID, res.State, code)}
	}
}

func (c *cli) execsStatus(args []string) error {
	return c.request("execs status", args, "EXEC_ID", "GET", func(id string) string { return "/v1/execs/" + id }, nil)
}

func (c *cli) execsKill(args []string) error {
	return c.request("execs kill", args, "EXEC_ID", "DELETE", func(id string) string { return "/v1/execs/" + id }, nil)
}

func (c *cli) execsLogs(args []string) error {
	pos, err := parse(newFlags("execs logs"), args, 1, 1, "EXEC_ID")
	if err != nil {
		return err
	}
	client, err := c.client()
	if err != nil {
		return err
	}
	_, err = client.ExecByID(pos[0]).Stream(c.ctx, 0, func(b []byte) error {
		_, err := c.stdout.Write(b)
		return err
	})
	return err
}

// ---- files ----

// Files move in pieces of this size, below the server's 64 MiB limit.
const fileChunk = 32 << 20

func (c *cli) fsLs(args []string) error {
	pos, err := parse(newFlags("fs ls"), args, 1, 2, "ID [DIR]")
	if err != nil {
		return err
	}
	dir := "/"
	if len(pos) > 1 {
		dir = pos[1]
	}
	client, err := c.client()
	if err != nil {
		return err
	}
	listing, err := client.FsList(c.ctx, pos[0], dir)
	if err != nil {
		return err
	}
	if listing.Truncated {
		fmt.Fprintf(c.stderr, "subctl: warning: the server returned %d of %d entries\n", len(listing.Entries), listing.Total)
	}
	return c.print(listing)
}

func (c *cli) fsRm(args []string) error {
	pos, err := parse(newFlags("fs rm"), args, 2, 2, "ID PATH")
	if err != nil {
		return err
	}
	client, err := c.client()
	if err != nil {
		return err
	}
	return client.FsRemove(c.ctx, pos[0], pos[1])
}

func (c *cli) fsPut(args []string) error {
	pos, err := parse(newFlags("fs put"), args, 3, 3, "ID LOCAL REMOTE")
	if err != nil {
		return err
	}
	id, local, remote := pos[0], pos[1], pos[2]
	client, err := c.client()
	if err != nil {
		return err
	}
	src := c.stdin
	if local != "-" {
		f, err := os.Open(local)
		if err != nil {
			return err
		}
		defer f.Close()
		src = f
	}
	buf := make([]byte, fileChunk)
	var total int64
	for first := true; ; first = false {
		n, readErr := io.ReadFull(src, buf)
		eof := readErr == io.EOF || readErr == io.ErrUnexpectedEOF
		if readErr != nil && !eof {
			return partial(remote, total, readErr)
		}
		switch {
		case first:
			err = client.FsWrite(c.ctx, id, remote, buf[:n])
		case n > 0:
			err = client.FsAppend(c.ctx, id, remote, buf[:n])
		}
		if err != nil {
			return partial(remote, total, err)
		}
		total += int64(n)
		if eof {
			fmt.Fprintf(c.stdout, "%s -> %s (%d bytes)\n", local, remote, total)
			return nil
		}
	}
}

func partial(remote string, written int64, err error) error {
	if written == 0 {
		return err
	}
	return fmt.Errorf("%s is incomplete, %d bytes were written: %w", remote, written, err)
}

func (c *cli) fsGet(args []string) error {
	pos, err := parse(newFlags("fs get"), args, 3, 3, "ID REMOTE LOCAL")
	if err != nil {
		return err
	}
	id, remote, local := pos[0], pos[1], pos[2]
	client, err := c.client()
	if err != nil {
		return err
	}
	if local == "-" {
		return c.download(client, id, remote, c.stdout)
	}
	mode := os.FileMode(0o644)
	if resolved, err := filepath.EvalSymlinks(local); err == nil {
		local = resolved // replace the file, not the link to it
	}
	if fi, err := os.Stat(local); err == nil {
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file; use - to write to stdout", local)
		}
		mode = fi.Mode().Perm()
	}
	// Download next to the target and rename, so a failure never leaves a
	// short file where a good one was.
	tmp, err := os.CreateTemp(filepath.Dir(local), ".subctl-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // fails harmlessly after the rename
	err = c.download(client, id, remote, tmp)
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), mode); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), local)
}

func (c *cli) download(client *substrate.Client, id, remote string, w io.Writer) error {
	for offset := int64(0); ; {
		data, err := client.FsReadRange(c.ctx, id, remote, offset, fileChunk)
		if err != nil {
			return err
		}
		if _, err := w.Write(data); err != nil {
			return err
		}
		offset += int64(len(data))
		if len(data) < fileChunk {
			return nil
		}
	}
}

// ---- ports and tokens ----

func (c *cli) portsExpose(args []string) error {
	fs := newFlags("ports expose")
	public, key := fs.Bool("public", false, ""), idempotencyFlag(fs)
	id, port, err := parsePort(fs, args, "ID PORT [--public]")
	if err != nil {
		return err
	}
	return c.call("POST", func(id string) string { return "/v1/sandboxes/" + id + "/ports" }, id,
		map[string]any{"port": port, "public": *public}, *key)
}

func (c *cli) portsClose(args []string) error {
	id, port, err := parsePort(newFlags("ports close"), args, "ID PORT")
	if err != nil {
		return err
	}
	client, err := c.client()
	if err != nil {
		return err
	}
	return client.ClosePort(c.ctx, id, port)
}

func parsePort(fs *flag.FlagSet, args []string, want string) (string, int, error) {
	pos, err := parse(fs, args, 2, 2, want)
	if err != nil {
		return "", 0, err
	}
	port, err := strconv.Atoi(pos[1])
	if err != nil || port < 1 || port > 65535 {
		return "", 0, usagef("%s: %q is not a port number (1-65535)", fs.Name(), pos[1])
	}
	return pos[0], port, nil
}

func (c *cli) tokensMint(args []string) error {
	fs := newFlags("tokens mint")
	scopes, ttl, key := fs.String("scopes", "exec,fs,ports", ""), fs.Int("ttl", 0, ""), idempotencyFlag(fs)
	pos, err := parse(fs, args, 1, 1, "ID [--scopes exec,fs,ports] [--ttl SECS]")
	if err != nil {
		return err
	}
	body := map[string]any{"scopes": strings.Split(*scopes, ",")}
	if *ttl != 0 {
		body["ttl_secs"] = *ttl
	}
	return c.call("POST", func(id string) string { return "/v1/sandboxes/" + id + "/tokens" }, pos[0], body, *key)
}

func (c *cli) tokensRevoke(args []string) error {
	pos, err := parse(newFlags("tokens revoke"), args, 1, 1, "ID")
	if err != nil {
		return err
	}
	client, err := c.client()
	if err != nil {
		return err
	}
	return client.RevokeTokens(c.ctx, pos[0])
}

// ---- templates and reporting ----

func (c *cli) templatesList(args []string) error {
	fs := newFlags("templates list")
	project := fs.String("project", "", "")
	if _, err := parse(fs, args, 0, 0, "[--project P]"); err != nil {
		return err
	}
	client, err := c.client()
	if err != nil {
		return err
	}
	return c.list(client, "/v1/templates", "templates", query("project_id", *project), 0)
}

func (c *cli) templatesCreate(args []string) error {
	fs := newFlags("templates create")
	var o substrate.TemplateOptions
	fs.StringVar(&o.Name, "name", "", "")
	fs.StringVar(&o.Image, "image", "", "")
	fs.StringVar(&o.RootfsPath, "rootfs", "", "") // refused by servers that manage images
	fs.StringVar(&o.KernelPath, "kernel", "", "")
	fs.IntVar(&o.MemMiB, "mem-mib", 512, "")
	fs.IntVar(&o.VCPUs, "vcpus", 1, "")
	fs.StringVar(&o.WarmCmd, "warm-cmd", "", "")
	fs.StringVar(&o.ProjectID, "project", "", "")
	key := idempotencyFlag(fs)
	if _, err := parse(fs, args, 0, 0, "--name N [--image I] [flags]"); err != nil {
		return err
	}
	if o.Name == "" {
		return usagef("templates create: --name is required")
	}
	client, err := c.client()
	if err != nil {
		return err
	}
	raw, err := client.Do(c.ctx, substrate.Request{Method: "POST", Path: "/v1/templates", Body: o,
		IdempotencyKey: *key, Replayable: true})
	if err != nil {
		return err
	}
	return c.print(raw)
}

func (c *cli) templatesDelete(args []string) error {
	return c.request("templates delete", args, "TEMPLATE_ID", "DELETE", func(id string) string { return "/v1/templates/" + id }, nil)
}

func (c *cli) events(args []string) error {
	fs := newFlags("events")
	kind, limit := fs.String("type", "", ""), fs.Int("limit", 50, "")
	var after timeFlag
	fs.Var(&after, "after", "")
	pos, err := parse(fs, args, 0, 1, "[SANDBOX_ID] [--type T] [--after TIME] [--limit N]")
	if err != nil {
		return err
	}
	if *limit < 1 {
		return usagef("events: --limit must be at least 1")
	}
	q := query("type", *kind, "after", millis(after))
	if len(pos) == 1 {
		q.Set("sandbox_id", pos[0])
	}
	client, err := c.client()
	if err != nil {
		return err
	}
	return c.list(client, "/v1/events", "events", q, *limit)
}

func (c *cli) usage(args []string) error {
	fs := newFlags("usage")
	groupBy, project := fs.String("group-by", "external_user_id", ""), fs.String("project", "", "")
	var from, to timeFlag
	fs.Var(&from, "from", "")
	fs.Var(&to, "to", "")
	if _, err := parse(fs, args, 0, 0, "[--group-by G] [--project P] [--from TIME] [--to TIME]"); err != nil {
		return err
	}
	client, err := c.client()
	if err != nil {
		return err
	}
	return c.list(client, "/v1/usage", "rows",
		query("group_by", *groupBy, "project_id", *project, "from", millis(from), "to", millis(to)), 0)
}

func millis(t timeFlag) string {
	if t.IsZero() {
		return ""
	}
	return strconv.FormatInt(t.UnixMilli(), 10)
}

func (c *cli) invoice(args []string) error {
	fs := newFlags("invoice")
	var from, to timeFlag
	fs.Var(&from, "from", "")
	fs.Var(&to, "to", "")
	if _, err := parse(fs, args, 0, 0, "[--from TIME] [--to TIME]"); err != nil {
		return err
	}
	client, err := c.client()
	if err != nil {
		return err
	}
	path := "/v1/usage/invoice"
	if q := query("from", rfc3339(from), "to", rfc3339(to)); len(q) > 0 {
		path += "?" + q.Encode()
	}
	raw, err := client.Do(c.ctx, substrate.Request{Method: "GET", Path: path})
	if err != nil {
		return err
	}
	return c.print(raw)
}

// show prints a route that takes no parameters.
func (c *cli) show(name, path string, args []string) error {
	if _, err := parse(newFlags(name), args, 0, 0, ""); err != nil {
		return err
	}
	return c.sendAndPrint(substrate.Request{Method: "GET", Path: path})
}

func (c *cli) sendAndPrint(r substrate.Request) error {
	client, err := c.client()
	if err != nil {
		return err
	}
	raw, err := client.Do(c.ctx, r)
	if err != nil {
		return err
	}
	return c.print(raw)
}

func (c *cli) keysList(args []string) error {
	if _, err := parse(newFlags("keys list"), args, 0, 0, ""); err != nil {
		return err
	}
	client, err := c.client()
	if err != nil {
		return err
	}
	return c.list(client, "/v1/keys", "keys", query(), 0)
}

func (c *cli) keysCreate(args []string) error {
	fs := newFlags("keys create")
	project, label := fs.String("project", "", ""), fs.String("label", "", "")
	var expires timeFlag
	fs.Var(&expires, "expires", "")
	idem := idempotencyFlag(fs)
	if _, err := parse(fs, args, 0, 0, "--project P [--label L] [--expires TIME]"); err != nil {
		return err
	}
	if *project == "" {
		return usagef("keys create: --project is required")
	}
	body := map[string]any{"project_id": *project, "label": *label}
	if !expires.IsZero() {
		body["expires_at"] = rfc3339(expires)
	}
	return c.sendAndPrint(substrate.Request{Method: "POST", Path: "/v1/keys", Body: body, IdempotencyKey: *idem, Replayable: true})
}

func (c *cli) keysRevoke(args []string) error {
	pos, err := parse(newFlags("keys revoke"), args, 1, 1, "KEY_ID")
	if err != nil {
		return err
	}
	id, err := substrate.EscapeID(pos[0])
	if err != nil {
		return usagef("%v", err)
	}
	return c.sendAndPrint(substrate.Request{Method: "DELETE", Path: "/v1/keys/" + id, Replayable: true})
}

func rfc3339(t timeFlag) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
