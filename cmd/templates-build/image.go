package main

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// guestInit is process 1 of an hv guest.
//
//go:embed init.sh
var guestInit []byte

const guestdPath = "usr/local/sbin/guestd"

// buildImage unpacks src and installs the result in dest under
// <name>-<digest>. The digest is of the content, so building the same thing
// twice is a no-op and a changed image never replaces one that is in use.
func buildImage(o options, src io.Reader, dest string) (_ string, err error) {
	// Staged inside dest so that the final rename stays on one filesystem.
	staging, err := os.MkdirTemp(dest, ".build-")
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, removeTree(staging)) }()

	tree := filepath.Join(staging, "rootfs")
	if err := os.Mkdir(tree, 0o755); err != nil {
		return "", err
	}
	root, err := os.OpenRoot(tree)
	if err != nil {
		return "", err
	}
	defer root.Close()
	if err := unpack(src, root, o.maxBytes); err != nil {
		return "", err
	}
	if err := completeRootfs(root, o.dns); err != nil {
		return "", err
	}
	if o.ext4 {
		if err := installAgent(root, o.guestd); err != nil {
			return "", err
		}
	}

	h := sha256.New()
	if err := tarTree(tree, h); err != nil {
		return "", err
	}
	built, suffix := tree, ""
	if o.ext4 {
		size, err := diskMiB(tree, o.sizeMiB)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(h, "size %d", size)
		built, suffix = filepath.Join(staging, "rootfs.ext4"), ".ext4"
		if err := makeExt4(tree, built, size); err != nil {
			return "", err
		}
	}
	final := filepath.Join(dest, o.name+"-"+hex.EncodeToString(h.Sum(nil))[:12]+suffix)
	if _, err := os.Lstat(final); err == nil {
		return final, nil
	}
	// Without this a crash could leave the final name on half-written files.
	if err := syncFS(staging); err != nil {
		return "", err
	}
	return final, os.Rename(built, final)
}

// completeRootfs adds what an exported image leaves out.
func completeRootfs(root *os.Root, dns []string) error {
	for _, dir := range []string{"etc", "proc", "sys", "dev", "run", "tmp", "root", "workspace"} {
		if _, err := root.Lstat(dir); err == nil {
			continue
		}
		if err := root.Mkdir(dir, 0o755); err != nil {
			return err
		}
	}
	if fi, err := root.Lstat("tmp"); err == nil && fi.IsDir() {
		if err := root.Chmod("tmp", 0o777|fs.ModeSticky); err != nil {
			return err
		}
	}
	// `docker export` leaves this file empty, and a distribution often makes it
	// a link into a resolver service that does not run here.
	const resolv = "etc/resolv.conf"
	fi, err := root.Lstat(resolv)
	if len(dns) == 0 || (err == nil && fi.Mode().IsRegular() && fi.Size() > 0) {
		return nil
	}
	return replaceFile(root, resolv, strings.NewReader("nameserver "+strings.Join(dns, "\nnameserver ")+"\n"), 0o644)
}

// installAgent makes the tree bootable: guestd plus an init that starts it.
func installAgent(root *os.Root, guestd string) error {
	if err := requireStatic(guestd); err != nil {
		return err
	}
	// The init is a shell script.
	for _, need := range []string{"bin/sh", "bin/mount"} {
		if _, err := root.Lstat(need); err != nil {
			return fmt.Errorf("the hv tier needs /%s in the image: %w", need, err)
		}
	}
	if err := root.MkdirAll("usr/local/sbin", 0o755); err != nil {
		return err
	}
	if err := root.MkdirAll("sbin", 0o755); err != nil {
		return err
	}
	f, err := os.Open(guestd)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := replaceFile(root, guestdPath, f, 0o755); err != nil {
		return err
	}
	// The kernel looks here first when the command line names no init.
	if err := replaceFile(root, "sbin/init", bytes.NewReader(guestInit), 0o755); err != nil {
		return err
	}
	// Empty, so that guestd gives every sandbox its own identity.
	return replaceFile(root, "etc/machine-id", strings.NewReader(""), 0o444)
}

func replaceFile(root *os.Root, name string, content io.Reader, mode fs.FileMode) error {
	if err := root.RemoveAll(name); err != nil {
		return err
	}
	return writeFile(root, name, content, mode)
}

// requireStatic refuses an agent that would die in the guest for lack of a
// loader, which the host would only see as an agent that never connects.
func requireStatic(path string) error {
	f, err := elf.Open(path)
	if err != nil {
		return fmt.Errorf("guestd: %w", err)
	}
	defer f.Close()
	want := map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64}[runtime.GOARCH]
	if f.Machine != want {
		return fmt.Errorf("guestd %s is built for %s, not for this machine", path, f.Machine)
	}
	for _, p := range f.Progs {
		if p.Type == elf.PT_INTERP {
			return fmt.Errorf("guestd %s is dynamically linked; build it with `make guestd-static`", path)
		}
	}
	return nil
}

// diskMiB returns the requested size, or one that fits the tree with room to
// work in.
func diskMiB(tree string, requested int64) (int64, error) {
	var bytes int64
	err := filepath.WalkDir(tree, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		const block = 4096
		bytes += block // the inode and its directory entry, generously
		if fi.Mode().IsRegular() {
			bytes += (fi.Size() + block - 1) / block * block
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	content := bytes>>20 + 1
	if requested == 0 {
		return content*5/4 + 512, nil
	}
	if requested < content+content/10 {
		return 0, fmt.Errorf("--size-mib %d is too small for %d MiB of content", requested, content)
	}
	return requested, nil
}

func makeExt4(tree, img string, sizeMiB int64) error {
	out, err := exec.Command("mkfs.ext4", "-q", "-F", "-L", "rootfs", "-d", tree, img, strconv.FormatInt(sizeMiB, 10)+"M").CombinedOutput()
	if err != nil {
		return fmt.Errorf("mkfs.ext4: %w: %s", err, out)
	}
	return os.Chmod(img, 0o644)
}

func syncFS(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return unix.Syncfs(int(d.Fd()))
}

// removeTree is os.RemoveAll for a tree with read-only directories, which stop
// everyone but root.
func removeTree(dir string) error {
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			return os.Chmod(path, 0o700)
		}
		return nil
	})
	return os.RemoveAll(dir)
}
