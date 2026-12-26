package gvisor

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/substrate-sh/substrate/internal/pathguard"
)

const (
	// templatePrepVersion is part of the cache key. Bump it whenever
	// layOutTemplate changes, or nodes keep serving trees prepared the old way.
	templatePrepVersion = "2"
	stagingPrefix       = ".prep-"
	readyMarker         = ".substrate-ready"
	templateKeyBytes    = 16
	// tmpPlaceholder keeps /tmp non-empty: runsc mounts a tmpfs sized at half
	// of HOST memory over an empty /tmp, which turns large temp
	// files into memory-limit kills and loses them when the sandbox stops.
	tmpPlaceholder = "tmp/.substrate-keep"
)

// prepareTemplate returns a SHARED, node-owned rootfs tree for a template,
// copying it at most once per template per node.
//
// It is only ever the lower layer of an overlay (see diskStore), so no guest
// writes to it and one tree serves every sandbox. A tree is never changed or
// deleted once published: disks refer to it for as long as they exist.
//
// It is a copy, not the operator's own directory, so that replacing an image
// cannot pull files away from under the sandboxes that were made from it.
func (d *Driver) prepareTemplate(src string) (string, error) {
	if src == "" {
		return "", errors.New("template has no rootfs path")
	}
	// Checked at every use, not only at registration: noded copies this tree
	// as root and hands it to a tenant, a symlink can be repointed, and rows
	// written before the check existed must not be trusted.
	real, err := pathguard.Resolve(src, d.cfg.TemplateRoots)
	if err != nil {
		return "", fmt.Errorf("template rootfs %q refused: %w", src, err)
	}
	fi, err := os.Stat(real)
	if err != nil {
		return "", err
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("template rootfs %q is not a directory", src)
	}
	// Keyed on path AND mtime so replacing a template produces a new tree.
	// A template edited in place WITHOUT touching its top directory keeps the
	// old key; templates are built as immutable trees by cmd/templates-build.
	sum := sha256.Sum256(fmt.Appendf(nil, "%s\x00%s\x00%d", templatePrepVersion, real, fi.ModTime().UnixNano()))
	key := hex.EncodeToString(sum[:templateKeyBytes])
	dst := filepath.Join(d.cfg.TemplateDir, key)

	d.tmplMu.Lock()
	defer d.tmplMu.Unlock()
	if p, ok := d.tmpl[key]; ok {
		return p, nil
	}
	// A previous run of this node may have prepared it already. The marker is
	// written LAST, so its presence means the copy completed.
	if _, err := os.Stat(filepath.Join(dst, readyMarker)); err == nil {
		d.tmpl[key] = dst
		return dst, nil
	}

	if err := os.MkdirAll(d.cfg.TemplateDir, 0o755); err != nil {
		return "", err
	}
	// Build under a temporary name and rename: a create interrupted halfway
	// must never leave a partial tree that a later create would trust.
	tmp, err := os.MkdirTemp(d.cfg.TemplateDir, stagingPrefix)
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	staging := filepath.Join(tmp, "rootfs")
	if err := os.Mkdir(staging, 0o755); err != nil {
		return "", err
	}
	if err := seedRootfs(staging, real); err != nil {
		return "", fmt.Errorf("copy template: %w", err)
	}
	if err := layOutTemplate(staging, real); err != nil {
		return "", fmt.Errorf("prepare template: %w", err)
	}
	// Disks depend on this tree from now on, also after a power cut.
	if err := syncFilesystem(staging); err != nil {
		return "", fmt.Errorf("write template to disk: %w", err)
	}
	if err := os.Rename(staging, dst); err != nil {
		if os.IsExist(err) || errors.Is(err, unix.ENOTEMPTY) {
			// Another node process won the race; its tree is as good as ours.
			d.tmpl[key] = dst
			return dst, nil
		}
		return "", fmt.Errorf("publish template: %w", err)
	}
	d.cfg.Log("prepared shared template", "src", real, "path", dst)
	d.tmpl[key] = dst
	return dst, nil
}

// templateFor returns the prepared template of a sandbox: the one its disk was
// made on, whatever became of the image since, or for a new sandbox the current
// one. Another tree under an existing disk would mix files of two versions.
func (d *Driver) templateFor(sandboxID, src string) (string, error) {
	key, err := d.disks.template(sandboxID)
	if err != nil {
		return "", err
	}
	if key == "" {
		return d.prepareTemplate(src)
	}
	dir := filepath.Join(d.cfg.TemplateDir, key)
	if _, err := os.Stat(filepath.Join(dir, readyMarker)); err != nil {
		return "", fmt.Errorf("the template this sandbox was made from is gone: %w", err)
	}
	return dir, nil
}

func syncFilesystem(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(unix.Syncfs(int(f.Fd())), f.Close())
}

func seedRootfs(dst, src string) error {
	out, err := exec.Command("cp", "-a", filepath.Clean(src)+"/.", dst).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, truncate(out))
	}
	return nil
}

// mountDirs are covered by mounts (or, for /tmp, useless as a link), so whatever
// the image or the guest has there may be replaced.
var mountDirs = []string{"proc", "sys", "dev", "dev/pts", "dev/shm", "tmp", sockDirGuest[1:]}

// restoreMountPoints puts back what the driver needs in a root filesystem that a
// guest may have rearranged before it was stopped. The agent is what matters
// most: through a link left in its place, a program of the guest would be started
// instead and be given the agent's token.
//
// The guest is not running, but its links are hostile. os.Root does not follow
// any that lead out of the tree.
func restoreMountPoints(rootfs string) error {
	root, err := os.OpenRoot(rootfs)
	if err != nil {
		return err
	}
	defer root.Close()
	tmp, err := root.Lstat("tmp")
	hadTmp := err == nil && tmp.IsDir()
	for _, dir := range mountDirs {
		if err := ensureDir(root, dir, true); err != nil {
			return err
		}
	}
	if !hadTmp {
		if err := root.Chmod("tmp", 0o777|fs.ModeSticky); err != nil {
			return err
		}
	}
	return errors.Join(ensureFile(root, shimInGuest), ensureFile(root, tmpPlaceholder))
}

// layOutTemplate creates the directories guest code expects and every bind
// mount point.
//
// The image's own symlinks are untrusted: /etc/resolv.conf commonly points
// elsewhere and could point at a host path. os.Root refuses to leave the tree,
// so nothing here can touch the host.
func layOutTemplate(staging, src string) error {
	root, err := os.OpenRoot(staging)
	if err != nil {
		return err
	}
	defer root.Close()

	for _, dir := range mountDirs {
		if err := ensureDir(root, dir, true); err != nil {
			return err
		}
	}
	for _, dir := range []string{"etc", "root", "run"} {
		if err := ensureDir(root, dir, false); err != nil {
			return err
		}
	}
	if err := root.Chmod("tmp", 0o777|fs.ModeSticky); err != nil {
		return err
	}
	for _, file := range []string{"etc/resolv.conf", "etc/hosts", tmpPlaceholder} {
		if err := ensureFile(root, file); err != nil {
			return err
		}
	}
	if err := replaceFile(root, shimInGuest, "", 0o755); err != nil {
		return err
	}
	return replaceFile(root, readyMarker, src+"\n", 0o444)
}

// ensureDir makes name a directory. With replace, a file or symlink in the way
// is removed; without it, a link is left alone, because the image chose it.
func ensureDir(root *os.Root, name string, replace bool) error {
	fi, err := root.Lstat(name)
	switch {
	case err == nil && fi.IsDir():
		return nil
	case err == nil && !replace:
		return nil
	case err == nil:
		if err := root.Remove(name); err != nil {
			return err
		}
	case !errors.Is(err, fs.ErrNotExist):
		return err
	}
	return root.Mkdir(name, 0o755)
}

// ensureFile keeps a regular file and replaces anything else, since a bind
// mount over a symlink would land on its target.
func ensureFile(root *os.Root, name string) error {
	if fi, err := root.Lstat(name); err == nil && fi.Mode().IsRegular() {
		return nil
	}
	return replaceFile(root, name, "", 0o644)
}

func replaceFile(root *os.Root, name, content string, mode fs.FileMode) error {
	if err := root.RemoveAll(name); err != nil {
		return err
	}
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	_, werr := f.WriteString(content)
	return errors.Join(werr, f.Close())
}
