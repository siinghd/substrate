package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type member struct {
	name string
	typ  byte
	body string
	link string
	mode int64
}

func file(name, body string, mode int64) member {
	return member{name: name, typ: tar.TypeReg, body: body, mode: mode}
}

func makeTar(t *testing.T, members ...member) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, m := range members {
		hdr := &tar.Header{Name: m.name, Typeflag: m.typ, Size: int64(len(m.body)), Linkname: m.link, Mode: m.mode, Uid: 1234, Gid: 1234}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(m.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return &buf
}

// smallImage has what both tiers need, with the awkward parts of a real image.
func smallImage() []member {
	return []member{
		{name: "./", typ: tar.TypeDir, mode: 0o755},
		{name: "bin/", typ: tar.TypeDir, mode: 0o755},
		file("bin/busybox", "#!busybox", 0o755),
		{name: "bin/sh", typ: tar.TypeSymlink, link: "/bin/busybox"},
		{name: "bin/mount", typ: tar.TypeLink, link: "bin/busybox", mode: 0o755},
		file("bin/su", "root please", 0o6755),
		{name: "sbin/init", typ: tar.TypeSymlink, link: "/bin/busybox"},
		{name: "etc/", typ: tar.TypeDir, mode: 0o755},
		file("etc/resolv.conf", "", 0o644),
		{name: "ro/", typ: tar.TypeDir, mode: 0o555},
		file("ro/inside", "x", 0o444),
		{name: "dev/null", typ: tar.TypeChar, mode: 0o666},
	}
}

func testOptions(name string) options {
	return options{name: name, dns: []string{"9.9.9.9"}, maxBytes: 1 << 20}
}

func build(t *testing.T, o options, src *bytes.Buffer) (string, error) {
	t.Helper()
	dest := t.TempDir()
	// t.TempDir cannot remove the read-only directories of a finished tree.
	t.Cleanup(func() { _ = removeTree(dest) })
	path, err := buildImage(o, src, dest)
	left, _ := filepath.Glob(filepath.Join(dest, ".build-*"))
	if len(left) != 0 {
		t.Errorf("staging left behind: %v", left)
	}
	return path, err
}

func TestBuildTree(t *testing.T) {
	path, err := build(t, testOptions("small"), makeTar(t, smallImage()...))
	if err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(path) || !strings.HasPrefix(filepath.Base(path), "small-") {
		t.Errorf("path = %q", path)
	}
	mode := func(name string) os.FileMode {
		fi, err := os.Lstat(filepath.Join(path, name))
		if err != nil {
			t.Fatal(err)
		}
		return fi.Mode()
	}
	if m := mode("bin/su"); m != 0o755 {
		t.Errorf("bin/su mode = %v: setuid and setgid must be stripped", m)
	}
	if m := mode("ro"); m.Perm() != 0o555 {
		t.Errorf("ro mode = %v", m)
	}
	if m := mode("tmp"); m&os.ModeSticky == 0 || m.Perm() != 0o777 {
		t.Errorf("tmp mode = %v", m)
	}
	if l, _ := os.Readlink(filepath.Join(path, "bin/sh")); l != "/bin/busybox" {
		t.Errorf("bin/sh -> %q", l)
	}
	if _, err := os.Lstat(filepath.Join(path, "dev/null")); err == nil {
		t.Error("a device node was created")
	}
	if b, _ := os.ReadFile(filepath.Join(path, "etc/resolv.conf")); string(b) != "nameserver 9.9.9.9\n" {
		t.Errorf("resolv.conf = %q", b)
	}
}

func TestUnpackRefusesEscapes(t *testing.T) {
	victim := t.TempDir()
	for name, members := range map[string][]member{
		"dot dot":            {file("../evil", "x", 0o644)},
		"buried dot dot":     {file("a/../../evil", "x", 0o644)},
		"absolute":           {file(victim+"/evil", "x", 0o644)},
		"through a symlink":  {{name: "out", typ: tar.TypeSymlink, link: victim}, file("out/evil", "x", 0o644)},
		"hard link outside":  {{name: "passwd", typ: tar.TypeLink, link: "../../../../etc/passwd"}},
		"hard link via link": {{name: "out", typ: tar.TypeSymlink, link: "/etc"}, {name: "pw", typ: tar.TypeLink, link: "out/passwd"}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := build(t, testOptions("x"), makeTar(t, members...)); err == nil {
				t.Error("accepted")
			}
			if left, _ := os.ReadDir(victim); len(left) != 0 {
				t.Errorf("wrote outside the tree: %v", left)
			}
		})
	}
}

func TestUnpackRefusesOtherInput(t *testing.T) {
	big := testOptions("x")
	big.maxBytes = 10
	for name, tc := range map[string]struct {
		o    options
		in   *bytes.Buffer
		want string
	}{
		"image archive": {testOptions("x"), makeTar(t, file("oci-layout", "{}", 0o644)), "docker export"},
		"docker save":   {testOptions("x"), makeTar(t, file("manifest.json", "[]", 0o644)), "docker export"},
		"empty":         {testOptions("x"), makeTar(t), "empty"},
		"not a tar":     {testOptions("x"), bytes.NewBufferString(strings.Repeat("junk", 500)), "read archive"},
		"too large":     {big, makeTar(t, file("a", "0123456789ab", 0o644)), "--max-mib"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := build(t, tc.o, tc.in)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want one naming %q", err, tc.want)
			}
		})
	}
}

func TestRebuildIsStableAndChangeIsNot(t *testing.T) {
	dest := t.TempDir()
	t.Cleanup(func() { _ = removeTree(dest) })
	var paths []string
	for _, body := range []string{"one", "one", "two"} {
		p, err := buildImage(testOptions("x"), makeTar(t, append(smallImage(), file("app", body, 0o644))...), dest)
		if err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	if paths[0] != paths[1] {
		t.Error("the same content got two names")
	}
	if paths[0] == paths[2] {
		t.Error("changed content reused the name of an image that may be in use")
	}
}

func TestSources(t *testing.T) {
	src := filepath.Join(t.TempDir(), "rootfs")
	if err := os.MkdirAll(filepath.Join(src, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "etc", "motd"), []byte("hi"), 0o644); err != nil {
		t.Fatal(err)
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	if err := tarTree(src, zw); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	tarball := filepath.Join(t.TempDir(), "rootfs.tar.gz")
	if err := os.WriteFile(tarball, gz.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	dest := t.TempDir()
	fromDir, err := install(options{name: "x", dir: src, dest: dest, maxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	fromTar, err := install(options{name: "x", tarball: tarball, dest: dest, maxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if fromDir != fromTar {
		t.Errorf("same tree, different images: %s and %s", fromDir, fromTar)
	}
}

// What the tool prints must be usable as printed, so a shell reads it here, with
// a subctl that prints one argument to a line.
func TestNextStepsAreCommands(t *testing.T) {
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "subctl"), []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" .\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	const path = "/srv/it's here/x-0123456789ab"
	var commands strings.Builder
	for line := range strings.Lines(nextSteps("x", path)) {
		if !strings.HasPrefix(line, "==> ") {
			commands.WriteString(line)
		}
	}
	cmd := exec.Command("sh", "-e", "-c", commands.String())
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	want := strings.Join([]string{
		"admin", "images", "create", "--name", "x", "--rootfs", path, ".",
		"templates", "create", "--name", "x", "--image", "x", ".", "",
	}, "\n")
	if err != nil || string(out) != want {
		t.Errorf("%v\n%s\nwant\n%s", err, out, want)
	}
}

func TestCheckOptions(t *testing.T) {
	ok := options{name: "x", dir: "d", maxBytes: 1}
	if err := checkOptions(ok, "", 0); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*options){
		"no source":           func(o *options) { o.dir = "" },
		"two sources":         func(o *options) { o.tarball = "t" },
		"path in name":        func(o *options) { o.name = "../x" },
		"ext4 without guestd": func(o *options) { o.ext4 = true },
	} {
		o := ok
		change(&o)
		if checkOptions(o, "", 0) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// staticBinary stands in for guestd: any static executable for this machine.
func staticBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "guestd")
	cmd := exec.Command("go", "build", "-o", bin, "../shim")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return bin
}

func TestBuildExt4(t *testing.T) {
	for _, tool := range []string{"mkfs.ext4", "debugfs"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
	o := testOptions("vm")
	o.ext4, o.sizeMiB, o.guestd = true, 64, staticBinary(t)
	path, err := build(t, o, makeTar(t, smallImage()...))
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Size() != 64<<20 || !strings.HasSuffix(path, ".ext4") {
		t.Fatalf("image %s: %v, %v", path, fi, err)
	}
	debugfs := func(request string) string {
		out, err := exec.Command("debugfs", "-R", request, path).CombinedOutput()
		if err != nil {
			t.Fatalf("debugfs %s: %v: %s", request, err, out)
		}
		return string(out)
	}
	for name, want := range map[string]string{
		"/usr/local/sbin/guestd": "Mode:  0755",
		"/sbin/init":             "Type: regular", // not the image's own symlink
		"/etc/machine-id":        "Size: 0",
		"/bin/su":                "Mode:  0755",
	} {
		if out := debugfs("stat " + name); !strings.Contains(out, want) {
			t.Errorf("%s: want %q in:\n%s", name, want, out)
		}
	}
	if out := debugfs("cat /sbin/init"); !strings.Contains(out, "/usr/local/sbin/guestd") {
		t.Errorf("init does not start guestd: %s", out)
	}
}

func TestExt4RefusesWhatCannotBoot(t *testing.T) {
	o := testOptions("vm")
	o.ext4, o.guestd = true, staticBinary(t)
	if _, err := build(t, o, makeTar(t, file("app", "x", 0o755))); err == nil || !strings.Contains(err.Error(), "/bin/sh") {
		t.Errorf("image without a shell: %v", err)
	}
	o.sizeMiB = 1
	if _, err := build(t, o, makeTar(t, smallImage()...)); err == nil || !strings.Contains(err.Error(), "--size-mib") {
		t.Errorf("disk smaller than its content: %v", err)
	}
	if exe, err := exec.LookPath("sh"); err == nil {
		o.guestd = exe
		if _, err := build(t, o, makeTar(t, smallImage()...)); err == nil || !strings.Contains(err.Error(), "dynamically linked") {
			t.Errorf("dynamically linked agent: %v", err)
		}
	}
}

// The init is the only thing between the kernel and the agent, so its respawn
// loop is run for real, against stand-ins for everything it touches.
func TestInitRestartsGuestd(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "starts")
	stub := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"mount", "ip", "mkdir"} {
		stub(name, "exit 0")
	}
	// The third restart ends the test by killing the init.
	stub("sleep", `[ "$(wc -l < `+log+`)" -lt 3 ] || kill -9 "$PPID"`)
	stub("guestd", "echo up >> "+log+"; exit 1")

	script := strings.NewReplacer(
		"/usr/local/sbin/guestd", filepath.Join(dir, "guestd"),
		"PATH=", "PATH="+dir+":",
		"/dev/console", "/dev/null",
	).Replace(string(guestInit))
	_ = exec.Command("sh", "-c", script).Run() // always killed
	b, _ := os.ReadFile(log)
	if n := strings.Count(string(b), "up"); n != 3 {
		t.Errorf("guestd was started %d times, want 3", n)
	}
}
