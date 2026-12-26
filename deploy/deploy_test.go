// Package deploy has no code, only tests of the files operators install.
package deploy

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// release lays out what a release archive holds, with stub binaries. The stub
// noded accepts a config that lacks the word "broken".
func release(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if out, err := exec.Command("cp", "-r", "systemd", "install.sh", mkdir(t, dir, "deploy")).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	bin := mkdir(t, dir, "bin")
	for _, name := range []string{"noded", "cell", "subctl", "templates-build", "substrate-shim"} {
		body := "#!/bin/sh\n# " + name + "\n"
		if name == "noded" {
			body += `[ "$3" = --check-config ] && [ ${#SUBSTRATE_JWT_SECRET} -ge 32 ] && ! grep -q broken "$2"` + "\n"
		}
		if name == "cell" {
			// Like the real one it refuses to replace a CA.
			body += `[ "$1" = generate-ca ] && [ ! -e "$2/node-ca.key" ] && umask 077 && date +%N >"$2/node-ca.key" && : >"$2/node-ca.crt"` + "\n"
		}
		put(t, filepath.Join(bin, name), body)
	}
	sum(t, bin)
	return dir
}

func mkdir(t *testing.T, elem ...string) string {
	t.Helper()
	dir := filepath.Join(elem...)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func put(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

func sum(t *testing.T, bin string) {
	t.Helper()
	cmd := exec.Command("sh", "-c", "sha256sum -- $(ls | grep -v SHA256SUMS) > SHA256SUMS")
	cmd.Dir = bin
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

func installer(t *testing.T, rel, destdir string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command(filepath.Join(rel, "deploy", "install.sh"), args...)
	cmd.Env = append(os.Environ(), "DESTDIR="+destdir)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func mustInstall(t *testing.T, rel, destdir string, args ...string) string {
	t.Helper()
	out, err := installer(t, rel, destdir, args...)
	if err != nil {
		t.Fatalf("install.sh %v: %v\n%s", args, err, out)
	}
	return out
}

func read(t *testing.T, elem ...string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(elem...))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// tree lists every path under dir with its mode.
func tree(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		out = append(out, strings.TrimPrefix(path, dir)+" "+fi.Mode().String())
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestInstallNode(t *testing.T) {
	rel, root := release(t), t.TempDir()
	out := mustInstall(t, rel, root)
	got := tree(t, root)
	for _, want := range []string{
		"/etc/substrate drwxr-x---",
		"/etc/substrate/noded.env -rw-------",
		"/etc/substrate/noded.yaml -rw-r-----",
		"/etc/systemd/system/substrate-noded.service -rw-r--r--",
		"/usr/local/bin/noded -rwxr-xr-x",
		"/usr/local/bin/subctl -rwxr-xr-x",
		"/usr/local/lib/substrate/substrate-shim -rwxr-xr-x",
		"/var/backups/substrate drwx------",
		"/var/lib/substrate drwx------",
	} {
		if !slices.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, strings.Join(got, "\n"))
		}
	}
	env := read(t, root, "etc/substrate/noded.env")
	for _, re := range []string{`SUBSTRATE_JWT_SECRET=[0-9a-f]{64}`, `SUBSTRATE_ADMIN_KEY=ak_[0-9a-f]{64}`, `SUBSTRATE_API_KEY=sk_[0-9a-f]{64}`} {
		m := regexp.MustCompile(`(?m)^` + re + `$`).FindString(env)
		if m == "" {
			t.Errorf("noded.env lacks %s", re)
			continue
		}
		if _, secret, _ := strings.Cut(m, "="); strings.Contains(out, secret) {
			t.Errorf("the installer printed %s", re)
		}
	}
}

// The cell's unit does not start without the CA. A second run must not make a new
// one, which would lock out every node.
func TestInstallCell(t *testing.T) {
	rel, root := release(t), t.TempDir()
	mustInstall(t, rel, root, "--role", "cell")
	got := tree(t, root)
	for _, want := range []string{
		"/etc/substrate/cell.env -rw-------",
		"/etc/substrate/cell.yaml -rw-r-----",
		"/etc/substrate/node-ca.key -rw-------",
		"/etc/systemd/system/substrate-cell.service -rw-r--r--",
		"/usr/local/bin/substrate-cell -rwxr-xr-x",
	} {
		if !slices.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, strings.Join(got, "\n"))
		}
	}
	unit := read(t, root, "etc/systemd/system/substrate-cell.service")
	for _, file := range []string{"cell.yaml", "node-ca.crt", "node-ca.key"} {
		if !strings.Contains(unit, "\nLoadCredential="+file+":/etc/substrate/"+file+"\n") {
			t.Errorf("the unit does not load %s", file)
		}
	}
	key := read(t, root, "etc/substrate/node-ca.key")
	mustInstall(t, rel, root, "--role", "cell")
	if read(t, root, "etc/substrate/node-ca.key") != key {
		t.Error("the CA was replaced")
	}
}

// src/index.mjs is a library: started as a program it exits at once.
func TestMCPImageStartsTheProgram(t *testing.T) {
	var pkg struct{ Bin map[string]string }
	if err := json.Unmarshal([]byte(read(t, "../mcp/package.json")), &pkg); err != nil {
		t.Fatal(err)
	}
	want := `CMD ["node", "` + strings.TrimPrefix(pkg.Bin["substrate-mcp"], "./") + `", "serve"]`
	if !strings.Contains(read(t, "docker/Dockerfile.mcp"), "\n"+want+"\n") {
		t.Errorf("Dockerfile.mcp lacks %s", want)
	}
}

func TestInstallAgainKeepsConfigAndSecrets(t *testing.T) {
	rel, root := release(t), t.TempDir()
	mustInstall(t, rel, root)
	env := read(t, root, "etc/substrate/noded.env")
	put(t, filepath.Join(root, "etc/substrate/noded.yaml"), "mine: true\n")

	// An upgrade: one binary changed.
	put(t, filepath.Join(rel, "bin/subctl"), "#!/bin/sh\n# newer\n")
	sum(t, filepath.Join(rel, "bin"))
	mustInstall(t, rel, root)

	if read(t, root, "etc/substrate/noded.env") != env {
		t.Error("secrets were replaced")
	}
	if got := read(t, root, "etc/substrate/noded.yaml"); got != "mine: true\n" {
		t.Errorf("config was replaced: %q", got)
	}
	if !strings.Contains(read(t, root, "usr/local/bin/subctl"), "newer") {
		t.Error("the binary was not upgraded")
	}
	before := tree(t, root)
	mustInstall(t, rel, root)
	if after := tree(t, root); !slices.Equal(before, after) {
		t.Errorf("a repeated install changed the tree:\n%v\n%v", before, after)
	}
}

func TestInstallRefusesBadChecksums(t *testing.T) {
	for name, tamper := range map[string]func(t *testing.T, bin string){
		"changed binary": func(t *testing.T, bin string) { put(t, filepath.Join(bin, "noded"), "#!/bin/sh\n# evil\n") },
		"unlisted binary": func(t *testing.T, bin string) {
			lines := strings.SplitAfter(read(t, bin, "SHA256SUMS"), "\n")
			lines = slices.DeleteFunc(lines, func(l string) bool { return strings.HasSuffix(l, " noded\n") })
			put(t, filepath.Join(bin, "SHA256SUMS"), strings.Join(lines, ""))
		},
		"no checksums": func(t *testing.T, bin string) {
			if err := os.Remove(filepath.Join(bin, "SHA256SUMS")); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			rel, root := release(t), t.TempDir()
			tamper(t, filepath.Join(rel, "bin"))
			if out, err := installer(t, rel, root); err == nil {
				t.Errorf("accepted:\n%s", out)
			}
			if got := tree(t, root); len(got) != 1 {
				t.Errorf("installed something: %v", got)
			}
		})
	}
}

func TestInstallDryRunChangesNothing(t *testing.T) {
	rel, root := release(t), t.TempDir()
	out := mustInstall(t, rel, root, "--dry-run", "--role", "both")
	if got := tree(t, root); len(got) != 1 {
		t.Errorf("dry run created %v", got)
	}
	if !strings.Contains(out, "would create: "+root+"/etc/substrate/noded.env") {
		t.Errorf("dry run does not mention the secrets file:\n%s", out)
	}
}

func TestInstallReportsInvalidConfig(t *testing.T) {
	rel, root := release(t), t.TempDir()
	mustInstall(t, rel, root)
	put(t, filepath.Join(root, "etc/substrate/noded.yaml"), "broken\n")
	if out, err := installer(t, rel, root); err == nil || !strings.Contains(out, "not valid") {
		t.Errorf("err = %v\n%s", err, out)
	}
}

func TestInstallRejectsBadArguments(t *testing.T) {
	rel := release(t)
	for _, args := range [][]string{{"--role", "nodes"}, {"--role"}, {"--dryrun"}, {"extra"}} {
		root := t.TempDir()
		if out, err := installer(t, rel, root, args...); err == nil {
			t.Errorf("%v accepted:\n%s", args, out)
		}
		if got := tree(t, root); len(got) != 1 {
			t.Errorf("%v installed something", args)
		}
	}
	if out, err := installer(t, rel, "relative/dir"); err == nil {
		t.Errorf("relative DESTDIR accepted:\n%s", out)
	}
}

func TestUninstallKeepsConfigAndData(t *testing.T) {
	rel, root := release(t), t.TempDir()
	mustInstall(t, rel, root, "--role", "both")
	put(t, filepath.Join(root, "var/lib/substrate/substrate.db"), "data")
	env := read(t, root, "etc/substrate/noded.env")

	mustInstall(t, rel, root, "--uninstall")
	left := strings.Join(tree(t, root), "\n")
	for _, gone := range []string{"substrate-noded.service", "bin/noded", "substrate-shim"} {
		if strings.Contains(left, gone) {
			t.Errorf("%s is still installed", gone)
		}
	}
	if !strings.Contains(left, "/usr/local/bin/substrate-cell ") || !strings.Contains(left, "/usr/local/bin/subctl ") {
		t.Error("removing the node broke the cell")
	}
	mustInstall(t, rel, root, "--uninstall", "--role", "cell")
	if left := strings.Join(tree(t, root), "\n"); strings.Contains(left, "/bin/") {
		t.Errorf("binaries left:\n%s", left)
	}
	if read(t, root, "etc/substrate/noded.env") != env || read(t, root, "var/lib/substrate/substrate.db") != "data" {
		t.Error("uninstall touched secrets or data")
	}
}

func TestUnits(t *testing.T) {
	node := read(t, "systemd/substrate-noded.service")
	// Any would break images or disks: see the comment in the unit.
	for _, bad := range []string{"\nRestrictSUIDSGID=", "\nUMask=", "\nPrivateDevices=", "\nDevicePolicy="} {
		if strings.Contains(node, bad) {
			t.Errorf("the node unit sets %s", strings.TrimSpace(bad))
		}
	}
	if !strings.Contains(node, "\nStateDirectoryMode=0700\n") {
		t.Error("the data directory is not private")
	}
	if _, err := exec.LookPath("systemd-analyze"); err != nil {
		t.Skip("systemd-analyze is not installed")
	}
	for _, unit := range []string{"systemd/substrate-noded.service", "systemd/substrate-cell.service"} {
		out, _ := exec.Command("systemd-analyze", "verify", unit).CombinedOutput()
		for line := range bytes.Lines(out) {
			// The binaries are not installed where the tests run.
			if !bytes.Contains(line, []byte("is not executable")) && bytes.Contains(line, []byte("substrate-")) {
				t.Errorf("%s", line)
			}
		}
	}
}
