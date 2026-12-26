package substrate

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// TestLive is a conformance test against a real server. Opt-in:
//
//	SUBSTRATE_URL=http://localhost:8080 SUBSTRATE_KEY=sk_... go test -run Live ./...
//
// It creates and destroys sandboxes from the template named by
// SUBSTRATE_TEMPLATE (default "demo").
func TestLive(t *testing.T) {
	baseURL, key, template := os.Getenv("SUBSTRATE_URL"), os.Getenv("SUBSTRATE_KEY"), os.Getenv("SUBSTRATE_TEMPLATE")
	if baseURL == "" || key == "" {
		t.Skip("set SUBSTRATE_URL and SUBSTRATE_KEY")
	}
	if template == "" {
		template = "demo"
	}
	c, err := New(baseURL, key)
	if err != nil {
		t.Fatal(err)
	}
	user := "conformance+" + newIdempotencyKey()
	create := func(t *testing.T) *Sandbox {
		sb, err := c.Sandboxes().Create(ctx, CreateOptions{TemplateName: template, ExternalUserID: user})
		if err != nil {
			t.Fatal(err)
		}
		return sb
	}
	sb := create(t)
	defer func() {
		if err := c.Sandboxes().Delete(ctx, sb.ID); err != nil {
			t.Errorf("destroy: %v", err)
		}
	}()
	shell := func(t *testing.T, c *Client, script string, o ExecOptions) *ExecResult {
		t.Helper()
		o.Timeout = 30 * time.Second
		res, err := c.Run(ctx, sb.ID, []string{"sh", "-c", script}, o)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}

	t.Run("binary output and exit code", func(t *testing.T) {
		res := shell(t, c, `printf '\000\377\376\r\n'; printf '%s' 'C:\new\readme'; exit 3`, ExecOptions{})
		if res.Output != "\x00\xff\xfe\r\n"+`C:\new\readme` || res.ExitCode != 3 {
			t.Fatalf("%+v", res)
		}
	})
	t.Run("large output", func(t *testing.T) {
		res := shell(t, c, `head -c 200000 /dev/zero | tr '\0' '\n'; printf END`, ExecOptions{})
		if res.Output != strings.Repeat("\n", 200000)+"END" {
			t.Fatalf("got %d bytes", len(res.Output))
		}
	})
	t.Run("stdin close", func(t *testing.T) {
		if res := shell(t, c, `wc -c`, ExecOptions{Stdin: strings.NewReader("hello")}); strings.TrimSpace(res.Output) != "5" {
			t.Fatalf("%+v", res)
		}
	})
	t.Run("kill", func(t *testing.T) {
		e, err := c.StartExec(ctx, sb.ID, []string{"sleep", "60"}, ExecOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if err := e.Kill(ctx); err != nil {
			t.Fatal(err)
		}
		if res, err := e.Wait(ctx, ExecOptions{Timeout: 20 * time.Second}); err != nil || res.State != "killed" {
			t.Fatalf("%+v, %v", res, err)
		}
	})
	t.Run("files", func(t *testing.T) {
		dir := "/tmp/conf-" + newIdempotencyKey()
		file := dir + "/a b#1.bin"
		if err := errors.Join(c.FsWrite(ctx, sb.ID, file, []byte("\x00\xff")), c.FsAppend(ctx, sb.ID, file, []byte("!"))); err != nil {
			t.Fatal(err)
		}
		if b, err := c.FsRead(ctx, sb.ID, file); err != nil || string(b) != "\x00\xff!" {
			t.Fatalf("%q, %v", b, err)
		}
		if l, err := c.FsList(ctx, sb.ID, dir); err != nil || len(l.Entries) != 1 || l.Entries[0].Name != "a b#1.bin" {
			t.Fatalf("%+v, %v", l, err)
		}
		if err := c.FsRemove(ctx, sb.ID, file); err != nil {
			t.Fatal(err)
		}
		if _, err := c.FsRead(ctx, sb.ID, file); !errors.Is(err, ErrNotFound) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("ports", func(t *testing.T) {
		if p, err := c.ExposePort(ctx, sb.ID, 8000, false); err != nil || p["url"] == "" {
			t.Fatalf("%v, %v", p, err)
		}
		if err := c.ClosePort(ctx, sb.ID, 8000); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("token", func(t *testing.T) {
		token, err := c.MintToken(ctx, sb.ID, []string{"exec"}, 60)
		if err != nil {
			t.Fatal(err)
		}
		scoped, err := New(baseURL, token)
		if err != nil {
			t.Fatal(err)
		}
		if res := shell(t, scoped, "echo hi", ExecOptions{}); res.Output != "hi\n" {
			t.Fatalf("%+v", res)
		}
	})
	t.Run("pagination and destroy", func(t *testing.T) {
		other := create(t)
		found, listErr := c.Sandboxes().ListWith(ctx, ListOptions{ExternalUserID: user, PageSize: 1})
		if err := c.Sandboxes().Delete(ctx, other.ID); err != nil {
			t.Fatal(err)
		}
		ids := map[string]bool{}
		for _, s := range found {
			ids[s.ID] = true
		}
		if want := fmt.Sprint(map[string]bool{sb.ID: true, other.ID: true}); listErr != nil || fmt.Sprint(ids) != want {
			t.Fatalf("listed %v, %v", ids, listErr)
		}
		// A server may forget a destroyed sandbox instead of reporting it.
		if err := c.Sandboxes().Wait(ctx, other.ID, []string{"destroyed"}, 30*time.Second); err != nil && !errors.Is(err, ErrNotFound) {
			t.Fatal(err)
		}
	})
}
