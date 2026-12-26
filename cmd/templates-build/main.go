// Command templates-build turns the filesystem of a container image, or a
// directory, into a template image a node can run: a directory tree for the
// kernel and process tiers, or with --ext4 a bootable disk for the hv tier.
//
//	docker create --name t alpine:3.25 && docker export t | templates-build --name alpine --from-oci-tar -
//
// See docs/TEMPLATES.md.
package main

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/substrate-sh/substrate/internal/snapstore"
	"github.com/substrate-sh/substrate/internal/version"
)

type options struct {
	name     string
	dir      string // source: a directory
	tarball  string // source: a flat rootfs tar, "-" for standard input
	dest     string
	dns      []string
	maxBytes int64

	ext4    bool
	guestd  string
	sizeMiB int64
}

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

func main() {
	var o options
	flag.StringVar(&o.name, "name", "", "template name (default: the base name of --dir)")
	flag.StringVar(&o.dir, "dir", "", "source: a root filesystem directory")
	flag.StringVar(&o.tarball, "from-oci-tar", "", "source: an image's flat filesystem, as `docker export` writes it; - for standard input, gzip accepted")
	flag.StringVar(&o.dest, "dest", "/var/lib/substrate/artifacts/templates", "where to install the image; must be inside driver.template_roots")
	dns := flag.String("dns", "1.1.1.1", "comma-separated resolvers written to an image that has none")
	maxMiB := flag.Int64("max-mib", 16384, "refuse a filesystem larger than this")
	flag.BoolVar(&o.ext4, "ext4", false, "build a bootable disk for the hv tier; needs root, mkfs.ext4 and --guestd")
	flag.StringVar(&o.guestd, "guestd", "", "static guestd binary to install (with --ext4)")
	flag.Int64Var(&o.sizeMiB, "size-mib", 0, "disk size with --ext4 (default: the content plus 512 MiB of free space)")
	chunks := flag.String("out", "", "only package --dir into a chunk store at this path; no driver reads one yet")
	cacheMiB := flag.Int64("cache-mb", 512, "chunk cache size in MB (with --out)")
	showVersion := flag.Bool("version", false, "print the version, then exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(version.String("templates-build"))
		return
	}
	o.maxBytes = *maxMiB << 20
	for s := range strings.SplitSeq(*dns, ",") {
		if s = strings.TrimSpace(s); s != "" {
			o.dns = append(o.dns, s)
		}
	}
	if o.name == "" && o.dir != "" {
		o.name = filepath.Base(filepath.Clean(o.dir))
	}
	if err := checkOptions(o, *chunks, flag.NArg()); err != nil {
		fmt.Fprintln(os.Stderr, "templates-build:", err)
		flag.Usage()
		os.Exit(2)
	}
	if err := run(o, *chunks, *cacheMiB<<20); err != nil {
		fmt.Fprintln(os.Stderr, "templates-build:", err)
		os.Exit(1)
	}
}

func checkOptions(o options, chunks string, extraArgs int) error {
	switch {
	case extraArgs > 0:
		return errors.New("unexpected positional argument")
	case (o.dir == "") == (o.tarball == ""):
		return errors.New("give exactly one of --dir and --from-oci-tar")
	case chunks != "" && (o.dir == "" || o.ext4):
		return errors.New("--out packages a --dir and nothing else")
	case !nameRe.MatchString(o.name):
		return fmt.Errorf("--name %q must match %s", o.name, nameRe)
	case o.ext4 && o.guestd == "":
		return errors.New("--ext4 needs --guestd: a disk without the guest agent boots and is never reachable")
	case o.sizeMiB < 0 || o.maxBytes <= 0:
		return errors.New("sizes must be positive")
	}
	return nil
}

func run(o options, chunks string, cacheBytes int64) error {
	// The modes below are what guests see; a private umask must not alter them.
	syscall.Umask(0o022)
	if chunks != "" {
		return packChunks(o.name, o.dir, chunks, cacheBytes)
	}
	if os.Geteuid() != 0 {
		// Unprivileged, every file would belong to this user inside the guest.
		if o.ext4 {
			return errors.New("--ext4 needs root so that the image's files belong to root")
		}
		fmt.Fprintf(os.Stderr, "warning: not running as root; the image's files will belong to uid %d (fine for development only)\n", os.Geteuid())
	}
	path, err := install(o)
	if err != nil {
		return err
	}
	fmt.Printf("==> installed %s\n%s", path, nextSteps(o.name, path))
	return nil
}

// install builds the image and returns its absolute path.
func install(o options) (string, error) {
	dest, err := filepath.Abs(o.dest)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return "", err
	}
	src, err := openSource(o)
	if err != nil {
		return "", err
	}
	defer src.Close()
	return buildImage(o, src, dest)
}

func openSource(o options) (io.ReadCloser, error) {
	if o.dir != "" {
		if fi, err := os.Stat(o.dir); err != nil {
			return nil, err
		} else if !fi.IsDir() {
			return nil, fmt.Errorf("%s is not a directory", o.dir)
		}
		r, w := io.Pipe()
		go func() { w.CloseWithError(tarTree(o.dir, w)) }()
		return r, nil
	}
	f := os.Stdin
	if o.tarball != "-" {
		var err error
		if f, err = os.Open(o.tarball); err != nil {
			return nil, err
		}
	}
	br := bufio.NewReader(f)
	if magic, _ := br.Peek(2); string(magic) == "\x1f\x8b" {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return nil, errors.Join(err, f.Close())
		}
		return struct {
			io.Reader
			io.Closer
		}{gz, f}, nil
	}
	return struct {
		io.Reader
		io.Closer
	}{br, f}, nil
}

func nextSteps(name, path string) string {
	// checkOptions allows only names that need no quotes; --dest may be any path.
	return fmt.Sprintf(`==> make it available, as the operator with SUBSTRATE_ADMIN_KEY set:
subctl admin images create --name %s --rootfs %s
==> then, as a tenant with SUBSTRATE_KEY set:
subctl templates create --name %s --image %s
`, name, shellQuote(path), name, name)
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// packChunks stores a tarred directory in the content-addressed chunk store.
func packChunks(id, dir, out string, cacheBytes int64) error {
	st, err := snapstore.New(filepath.Join(out, "chunks"), cacheBytes, nil)
	if err != nil {
		return err
	}
	blobPath := filepath.Join(out, "rootfs.tar")
	fmt.Printf("==> tarring %s -> %s\n", dir, blobPath)
	if err := tarDir(dir, blobPath); err != nil {
		return fmt.Errorf("tar: %w", err)
	}
	f, err := os.Open(blobPath)
	if err != nil {
		return err
	}
	defer f.Close()

	fmt.Printf("==> chunking into content-addressed store\n")
	ix, err := st.PutBlob(context.Background(), id, f)
	if err != nil {
		return err
	}
	hotPct := 0
	if ix.TotalSize > 0 {
		hotPct = int(ix.HotBytes() * 100 / ix.TotalSize)
	}
	mb, err := json.MarshalIndent(map[string]any{
		"id":            ix.ID,
		"total_size":    ix.TotalSize,
		"chunk_size":    ix.ChunkSize,
		"chunks":        len(ix.Chunks),
		"hot_set_bytes": ix.HotBytes(),
		"hot_set_pct":   hotPct,
		"index_file":    filepath.Join(out, "chunks", "indexes", id+".json"),
		"blob":          blobPath,
	}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(out, "template.json"), mb, 0o644); err != nil {
		return err
	}
	fmt.Println(string(mb))
	return nil
}

func tarDir(src, dst string) error {
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	return errors.Join(tarTree(src, out), out.Close())
}
