// Command conformance runs the Go SDK against the node at SUBSTRATE_URL.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/substrate-sh/substrate/sdk/go/substrate"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := run(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "go sdk:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context) (err error) {
	c, err := substrate.New(os.Getenv("SUBSTRATE_URL"), os.Getenv("SUBSTRATE_KEY"))
	if err != nil {
		return err
	}
	sb, err := c.Sandboxes().Create(ctx, substrate.CreateOptions{TemplateName: "demo"})
	if err != nil {
		return fmt.Errorf("create: %w", err)
	}
	defer func() { err = errors.Join(err, c.Sandboxes().Delete(ctx, sb.ID)) }()

	r, err := c.Exec(ctx, sb.ID, []string{"sh", "-c", `printf 'one\n\ntwo\\n'; exit 3`}, nil, nil)
	if err != nil {
		return fmt.Errorf("exec: %w", err)
	}
	if r.ExitCode != 3 || r.Output != "one\n\ntwo\\n" {
		return fmt.Errorf("exec = %d, %q", r.ExitCode, r.Output)
	}

	const path = "/workspace/a b?#.bin"
	data := []byte{0, 1, 2, '\r', '\n', 0xff}
	if err := c.FsWrite(ctx, sb.ID, path, data); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	got, err := c.FsRead(ctx, sb.ID, path)
	if err != nil {
		return fmt.Errorf("read: %w", err)
	}
	if !bytes.Equal(got, data) {
		return fmt.Errorf("read back %q, wrote %q", got, data)
	}
	return nil
}
