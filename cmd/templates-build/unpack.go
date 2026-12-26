package main

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
)

// unpack writes a flat root filesystem tar into root, which must be empty.
//
// The archive is untrusted: it comes from a container image, and this runs as
// root. os.Root refuses every path that leaves the tree, including through a
// symlink the archive created earlier. Setuid and setgid bits are dropped,
// since guests run with no_new_privs and gain nothing from them. Owners,
// extended attributes and device nodes are not reproduced.
func unpack(r io.Reader, root *os.Root, maxBytes int64) error {
	// Applied last: a read-only directory would refuse its own contents.
	dirModes := map[string]fs.FileMode{}
	var total int64
	entries := 0
	for tr := tar.NewReader(r); ; {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read archive: %w", err)
		}
		name, err := entryName(hdr.Name)
		if err != nil {
			return err
		}
		if name == "oci-layout" || name == "manifest.json" {
			return errors.New("this is an image archive with layers, not a filesystem: " +
				"use `docker create` and `docker export`, not `docker save`")
		}
		if name == "." {
			continue
		}
		total += hdr.Size
		if total > maxBytes {
			return fmt.Errorf("filesystem is larger than %d MiB (--max-mib)", maxBytes>>20)
		}
		if hdr.Typeflag == tar.TypeDir {
			dirModes[name] = fs.FileMode(hdr.Mode) & 0o777
		}
		if err := unpackEntry(tr, root, hdr, name); err != nil {
			return fmt.Errorf("%s: %w", hdr.Name, err)
		}
		entries++
	}
	if entries == 0 {
		return errors.New("the archive is empty")
	}
	for name, mode := range dirModes {
		// A later entry may have replaced the directory.
		if fi, err := root.Lstat(name); err != nil || !fi.IsDir() {
			continue
		}
		if err := root.Chmod(name, mode); err != nil {
			return err
		}
	}
	return nil
}

// entryName cleans a member name and refuses one that climbs out of the tree.
// Checking it here gives a clear error; os.Root is what enforces it.
func entryName(raw string) (string, error) {
	if strings.HasPrefix(raw, "/") || strings.Contains("/"+raw+"/", "/../") {
		return "", fmt.Errorf("archive member %q leaves the root filesystem", raw)
	}
	return path.Clean(raw), nil
}

func unpackEntry(tr *tar.Reader, root *os.Root, hdr *tar.Header, name string) error {
	if err := root.MkdirAll(path.Dir(name), 0o755); err != nil {
		return err
	}
	fi, err := root.Lstat(name)
	switch {
	case err == nil && fi.IsDir() && hdr.Typeflag == tar.TypeDir:
		return nil
	case err == nil:
		if err := root.RemoveAll(name); err != nil {
			return err
		}
	case !errors.Is(err, fs.ErrNotExist):
		return err
	}
	switch hdr.Typeflag {
	case tar.TypeDir:
		return root.Mkdir(name, 0o700)
	case tar.TypeSymlink:
		// The target is only text to the guest; nothing here follows it.
		return root.Symlink(hdr.Linkname, name)
	case tar.TypeLink:
		target, err := entryName(hdr.Linkname)
		if err != nil {
			return err
		}
		return root.Link(target, name)
	case tar.TypeReg:
		return writeFile(root, name, tr, fs.FileMode(hdr.Mode)&0o777)
	case tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
		return nil // the runtime provides /dev
	default:
		return fmt.Errorf("unsupported entry type %q", hdr.Typeflag)
	}
}

// writeFile creates name, which must not exist, with exactly mode.
func writeFile(root *os.Root, name string, content io.Reader, mode fs.FileMode) error {
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, content)
	if err == nil {
		err = f.Chmod(mode) // not subject to the umask, unlike OpenFile
	}
	return errors.Join(err, f.Close())
}
