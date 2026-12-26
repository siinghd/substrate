// Command subctl is the substrate CLI: drive sandboxes from a terminal or
// scripts. Talks to any substrate endpoint, a standalone noded or a hosted one.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/substrate-sh/substrate/cmd/subctl/internal/substrate"
	"github.com/substrate-sh/substrate/internal/version"
)

// The Go SDK is a separate module, and depending on it from here would need a
// replace directive, which breaks `go install`. So this is a copy; a test
// fails when it differs from the original.
//go:generate cp ../../sdk/go/substrate/client.go ../../sdk/go/substrate/exec.go ../../sdk/go/substrate/http.go internal/substrate/

const usage = `subctl - substrate CLI

Usage:
  subctl COMMAND [flags] [arguments]

Sandboxes:
  sandboxes list [--user U] [--state S] [--project P]
  sandboxes create --template T [--user U] [--env K=V]... [--isolation hv|kernel|process]
                   [--mem-mib N] [--vcpus N] [--ttl-idle SECS] [--ttl-absolute SECS]
                   [--project P] [--region R] [--no-wait] [--wait-timeout 30s]
                                     Create a sandbox and wait until it runs
  sandboxes get|destroy|pause|resume|snapshot ID

Commands in a sandbox:
  exec [-i] [--timeout D] [--cwd DIR] [--env K=V]... [--tty] ID -- CMD...
                                     Run a command, stream its output and exit
                                     with its exit code. -i sends stdin.
  execs status|logs|kill EXEC_ID     Inspect or stop a command by its id

Files:
  fs put ID LOCAL REMOTE             Upload a file ("-" reads stdin)
  fs get ID REMOTE LOCAL             Download a file ("-" writes stdout)
  fs ls ID [DIR]                     List a directory
  fs rm ID PATH                      Delete a file or a directory tree

Access:
  ports expose ID PORT [--public]    Expose a port; prints the preview URL
  ports close ID PORT                Withdraw it
  tokens mint ID [--scopes s1,s2] [--ttl SECS]
                                     Mint a token for this sandbox only
  tokens revoke ID                   Revoke every token of this sandbox

Templates and reporting:
  templates list [--project P]
  templates create --name N [--image I] [--mem-mib N] [--vcpus N] [--warm-cmd C] [--project P]
  templates delete TEMPLATE_ID       Refused while a sandbox made from it exists
  events [SANDBOX_ID] [--type T] [--after TIME] [--limit N]
  usage [--group-by external_user_id|project_id|sandbox_id] [--project P] [--from TIME] [--to TIME]
  invoice [--from TIME] [--to TIME]
  plan                               The plan your organisation is on
  egress                             Outbound traffic this month and its quota

Keys (need an organisation key):
  keys list
  keys create --project P [--label L] [--expires TIME]
                                     Create a project key; its secret is printed once
  keys revoke KEY_ID

Operators (need SUBSTRATE_ADMIN_KEY):
  admin orgs list
  admin orgs create --name N
  admin orgs suspend ORG_ID [--reason R]
  admin orgs unsuspend ORG_ID
  admin projects list --org ORG_ID
  admin projects create --org ORG_ID --name N [--max-sandboxes N]
  admin keys list --org ORG_ID
  admin keys create --org ORG_ID [--project P] [--label L] [--expires TIME] [--quiet]
                                     Create a key; its secret is printed once
  admin keys revoke KEY_ID
  admin images list
  admin images create --name N --rootfs PATH [--kernel PATH]
  admin images delete IMAGE_ID       Refused while a template uses it
  admin plans list
  admin plans create --id ID --currency C [--name N] [--price UNIT=NANO_CENTS]...
                     [--included-cents N] [--minimum-cents N] [--egress-quota-bytes N]
                                     Create a plan, or the next version of one.
                                     Units: sandbox_second, cpu_second, gib_hour,
                                     egress_gb
  admin plans show ORG_ID            The plan an organisation is on now
  admin plans assign ORG_ID --plan ID [--version N] [--from TIME]
  admin quotas set ORG_ID --egress-bytes N
                                     Outbound traffic per month; 0 uses the plan's
                                     quota, -1 removes the limit
  admin audit [--org ORG_ID] [--limit N]
                                     Administrative changes, newest first

Operators of a fleet (SUBSTRATE_URL is the cell):
  admin enroll-tokens list
  admin enroll-tokens create --shared | --org ORG_ID [--node NODE_ID] [--ttl SECS] [--quiet]
                                     Let one machine join; the token is printed once
  admin enroll-tokens delete TOKEN_ID
  admin nodes list
  admin nodes drain NODE_ID          Place no new sandboxes there
  admin nodes resume NODE_ID         Undo a drain
  admin nodes remove NODE_ID [--force]
                                     End its credentials. --force gives up the
                                     sandboxes on it as lost

  version                            Print version
  help                               Print this text

Creating commands accept --idempotency-key KEY: repeating a command with the
same key returns the first result instead of doing the work again. TIME is RFC
3339, such as 2026-01-31T00:00:00Z. With --quiet only the new secret is printed.

Exit status:
  exec: the command's own exit code; 124 after --timeout, 125 if subctl or the
  server failed, 130 when interrupted, 137 when the command was killed.
  Everything else: 0 on success, 1 on failure, 2 for a wrong command line.

Environment:
  SUBSTRATE_URL        API base URL (default http://localhost:8080)
  SUBSTRATE_KEY        API key (sk_... / pk_...) or sandbox token
  SUBSTRATE_ADMIN_KEY  Operator key (ak_...), used by "admin" only
  SUBSTRATE_CA_CERT    PEM file of a CA to trust as well as the system's, such as
                       the node-ca.crt of a cell, whose nodes use a private CA
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	c := &cli{ctx: ctx, stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr, getenv: os.Getenv}
	code := c.main(os.Args[1:])
	stop()
	os.Exit(code)
}

// cli holds what a command needs from its surroundings, so tests can supply it.
type cli struct {
	ctx    context.Context
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
	getenv func(string) string
}

// usageError means the command line was wrong; nothing was sent.
type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

func usagef(format string, args ...any) error { return usageError{fmt.Sprintf(format, args...)} }

// exitError carries the exit status of a remote command. A nil err means there
// is nothing to report: the command itself failed, not subctl.
type exitError struct {
	code int
	err  error
}

func (e exitError) Error() string {
	if e.err == nil {
		return fmt.Sprintf("exit status %d", e.code)
	}
	return e.err.Error()
}

func (c *cli) main(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(c.stderr, usage)
		return 2
	}
	err := c.dispatch(args[0], args[1:])
	var exit exitError
	var wrong usageError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &exit):
		if exit.err != nil {
			fmt.Fprintln(c.stderr, "subctl:", exit.err)
		}
		return exit.code
	case errors.As(err, &wrong):
		fmt.Fprintf(c.stderr, "subctl: %v\nRun `subctl help` for usage.\n", err)
		return 2
	default:
		fmt.Fprintln(c.stderr, "subctl:", err)
		return 1
	}
}

func (c *cli) dispatch(name string, args []string) error {
	switch name {
	case "sandboxes":
		return c.verb(name, args, map[string]command{
			"list": c.sandboxesList, "create": c.sandboxesCreate, "get": c.sandboxesGet, "destroy": c.sandboxesDestroy,
			"pause": c.sandboxAction("pause"), "resume": c.sandboxAction("resume"), "snapshot": c.sandboxAction("snapshots"),
		})
	case "exec":
		return c.exec(args)
	case "execs":
		return c.verb(name, args, map[string]command{"status": c.execsStatus, "logs": c.execsLogs, "kill": c.execsKill})
	case "fs":
		return c.verb(name, args, map[string]command{"put": c.fsPut, "get": c.fsGet, "ls": c.fsLs, "rm": c.fsRm})
	case "ports":
		return c.verb(name, args, map[string]command{"expose": c.portsExpose, "close": c.portsClose})
	case "tokens":
		return c.verb(name, args, map[string]command{"mint": c.tokensMint, "revoke": c.tokensRevoke})
	case "templates":
		return c.verb(name, args, map[string]command{"list": c.templatesList, "create": c.templatesCreate, "delete": c.templatesDelete})
	case "events":
		return c.events(args)
	case "usage":
		return c.usage(args)
	case "invoice":
		return c.invoice(args)
	case "plan":
		return c.show("plan", "/v1/plan", args)
	case "egress":
		return c.show("egress", "/v1/usage/egress", args)
	case "keys":
		return c.verb(name, args, map[string]command{"list": c.keysList, "create": c.keysCreate, "revoke": c.keysRevoke})
	case "admin":
		return c.admin(args)
	case "version", "--version":
		if _, err := parse(newFlags("version"), args, 0, 0, ""); err != nil {
			return err
		}
		fmt.Fprintln(c.stdout, version.String("subctl"))
		return nil
	case "help", "-h", "--help":
		fmt.Fprint(c.stdout, usage)
		return nil
	}
	return usagef("unknown command %q", name)
}

type command func(args []string) error

// verb runs the subcommand named by args[0]. An unknown one is an error, never
// a default: "ports close" once exposed the port it was asked to close.
func (c *cli) verb(group string, args []string, verbs map[string]command) error {
	names := make([]string, 0, len(verbs))
	for name := range verbs {
		names = append(names, name)
	}
	if len(args) == 0 {
		return usagef("%s needs a subcommand: %s", group, sorted(names))
	}
	run, ok := verbs[args[0]]
	if !ok {
		return usagef("unknown subcommand %q; %s has: %s", args[0], group, sorted(names))
	}
	return run(args[1:])
}

// ---- command line ----

func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard) // main reports the error
	return fs
}

// parse accepts flags before, between and after the positional arguments,
// which the flag package does not. "--" ends the flags.
func parse(fs *flag.FlagSet, args []string, minArgs, maxArgs int, want string) ([]string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, usagef("%s: %v", fs.Name(), err)
		}
		rest := fs.Args()
		if len(rest) == 0 {
			break
		}
		if n := len(args) - len(rest); n > 0 && args[n-1] == "--" {
			positional = append(positional, rest...)
			break
		}
		positional = append(positional, rest[0])
		args = rest[1:]
	}
	if len(positional) < minArgs || len(positional) > maxArgs {
		return nil, usagef("usage: subctl %s %s", fs.Name(), want)
	}
	return positional, nil
}

// envFlag collects repeated --env K=V flags.
type envFlag map[string]string

func (e envFlag) String() string { return "" }
func (e envFlag) Set(v string) error {
	name, value, ok := strings.Cut(v, "=")
	if !ok || name == "" {
		return errors.New("want K=V")
	}
	e[name] = value
	return nil
}

func idempotencyFlag(fs *flag.FlagSet) *string {
	return fs.String("idempotency-key", "", "")
}

// ---- API access ----

func (c *cli) client() (*substrate.Client, error) { return c.clientFor("SUBSTRATE_KEY") }

func (c *cli) clientFor(keyVar string) (*substrate.Client, error) {
	key := c.getenv(keyVar)
	if key == "" {
		return nil, fmt.Errorf("%s is not set", keyVar)
	}
	base := c.getenv("SUBSTRATE_URL")
	if base == "" {
		base = "http://localhost:8080"
	}
	client, err := substrate.New(base, key)
	if err != nil {
		return nil, fmt.Errorf("SUBSTRATE_URL: %w", err)
	}
	client.UserAgent = "subctl/" + version.Version
	if path := c.getenv("SUBSTRATE_CA_CERT"); path != "" {
		if client.HTTP, err = trusting(path); err != nil {
			return nil, fmt.Errorf("SUBSTRATE_CA_CERT: %w", err)
		}
	}
	return client, nil
}

// trusting returns an HTTP client that also accepts servers certified by the CA
// in path. The system's CAs stay, so that the variable can remain set while
// SUBSTRATE_URL changes between a node and a cell with a public certificate.
func trusting(path string) (*http.Client, error) {
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		roots = x509.NewCertPool() // trust less, not more
	}
	if !roots.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s holds no PEM certificate", path)
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	return &http.Client{Transport: transport}, nil
}

// print writes v as indented JSON. A nil or empty document prints nothing.
func (c *cli) print(v any) error {
	if raw, ok := v.(json.RawMessage); ok && len(raw) == 0 {
		return nil
	}
	enc := json.NewEncoder(c.stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// isSet reports whether the flag was given, whatever its value.
func isSet(fs *flag.FlagSet, name string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) { found = found || f.Name == name })
	return found
}
