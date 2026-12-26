package deploy

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// shellBlocks returns the commands of a Markdown text.
func shellBlocks(text string) []string {
	var out []string
	for _, m := range regexp.MustCompile("(?ms)^```sh\n(.*?)^```$").FindAllStringSubmatch(text, -1) {
		out = append(out, m[1])
	}
	return out
}

// replaceAll replaces every pair, and fails if one does not occur: the document
// has changed then, and the test no longer covers what it says.
func replaceAll(t *testing.T, script string, pairs [][2]string) string {
	t.Helper()
	for _, p := range pairs {
		if !strings.Contains(script, p[0]) {
			t.Fatalf("the documented commands no longer contain %q", p[0])
		}
		script = strings.ReplaceAll(script, p[0], p[1])
	}
	return script
}

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// systemctlStub runs noded the way the unit does. Only the verbs the documents
// use exist, so that a typo fails.
const systemctlStub = `#!/bin/bash
set -eu
verb=$1; [ "$verb $2" != "enable --now" ] || { verb=start; shift; }
[ "$2" = substrate-noded ]
stop() {
  [ -e ROOT/noded.pid ] || return 0
  kill "$(cat ROOT/noded.pid)"
  for _ in $(seq 300); do kill -0 "$(cat ROOT/noded.pid)" 2>/dev/null || break; sleep 0.1; done
  ! kill -0 "$(cat ROOT/noded.pid)" 2>/dev/null
  rm ROOT/noded.pid
}
start() {
  set -a; . ROOT/etc/substrate/noded.env; set +a
  ROOT/usr/local/bin/noded --config ROOT/etc/substrate/noded.yaml >>ROOT/noded.log 2>&1 </dev/null &
  echo $! > ROOT/noded.pid
}
case $verb in start) start;; stop) stop;; restart) stop; start;; *) exit 64;; esac
`

// Runs docs/GETTING-STARTED.md from the first command to the last, with the real
// installer and binaries. sudo and systemctl are stubs, the installer writes
// below a temporary directory, and the tier is `process`, because the others
// need root. The first command, `make bin`, writes to bin/ in the checkout.
func TestGettingStarted(t *testing.T) {
	if testing.Short() {
		t.Skip("builds all binaries and runs a node")
	}
	for _, tool := range []string{"bash", "curl", "jq", "make", "openssl"} {
		if _, err := exec.LookPath(tool); err != nil {
			if os.Getenv("CI") != "" {
				t.Fatalf("%s is not installed", tool)
			}
			t.Skipf("%s is not installed", tool)
		}
	}
	// Not t.TempDir: agent sockets live below it, and their path is limited.
	root, err := os.MkdirTemp("/tmp", "sbgs")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	api, gateway, metrics, console := freeAddr(t), freeAddr(t), freeAddr(t), freeAddr(t)

	config := read(t, "systemd/substrate-noded.yaml.example")
	config = replaceAll(t, config, [][2]string{
		{"127.0.0.1:8080", api}, {"127.0.0.1:8081", gateway}, {"127.0.0.1:9090", metrics}, {"127.0.0.1:8082", console},
		{"/var/", root + "/var/"}, {"/usr/local/lib/", root + "/usr/local/lib/"},
		{"name: gvisor", "name: process"}, {"allow_process: false", "allow_process: true"},
		{"allow_process_tier_previews: false", "allow_process_tier_previews: true"},
	})
	put(t, filepath.Join(root, "config"), config)

	stubs := mkdir(t, root, "stubs")
	put(t, filepath.Join(stubs, "sudo"), "#!/bin/sh\nexec \"$@\"\n")
	put(t, filepath.Join(stubs, "sudoedit"), "#!/bin/sh\ncp "+root+"/config \"$1\"\n")
	put(t, filepath.Join(stubs, "systemctl"), strings.ReplaceAll(systemctlStub, "ROOT", root))
	t.Cleanup(func() {
		if out, err := exec.Command(filepath.Join(stubs, "systemctl"), "stop", "substrate-noded").CombinedOutput(); err != nil {
			t.Errorf("stop the node: %v: %s", err, out)
		}
	})

	// The image only has to be an archive; this tier runs the host's programs.
	image := mkdir(t, root, "image", "bin")
	put(t, filepath.Join(image, "sh"), "#!/bin/sh\n")

	script := strings.Join(shellBlocks(read(t, "../docs/GETTING-STARTED.md")), "\n")
	script = replaceAll(t, script, [][2]string{
		// What needs the internet, root or a guest of its own.
		{"sudo tools/gvisor/fetch.sh /usr/local/bin/runsc\n", ""},
		{`curl -fsSL -o "$work/$image" "https://dl-cdn.alpinelinux.org/alpine/v3.25/releases/$(uname -m)/$image"`,
			`tar -C ` + root + `/image -czf "$work/$image" .`},
		{"sha256sum --check --ignore-missing", "cat >/dev/null"},
		{`subctl exec "$sb" -- apk add --no-cache busybox-extras` + "\n", ""},
		{`subctl exec "$sb" -- httpd -p 8000 -h site`, fmt.Sprintf(`echo %s > %s/site`, "$sb", root)},
		{"8000", "PORT"},
		{"templates-build --name", "templates-build --dest /var/lib/substrate/artifacts/templates --name"},
		// Another place, other ports.
		{"127.0.0.1:8080", api}, {"127.0.0.1:8081", gateway}, {"127.0.0.1:9090", metrics},
		{"/etc/substrate", root + "/etc/substrate"}, {"/var/", root + "/var/"},
	})
	// The web server is this test, on the port the sandbox is said to listen on:
	// a sandbox of this tier shares the host's network.
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, "hello from the sandbox")
	}))
	defer site.Close()
	_, port, _ := net.SplitHostPort(site.Listener.Addr().String())
	script = strings.ReplaceAll(script, "PORT", port)

	begin := time.Now()
	cmd := exec.Command("bash", "-euo", "pipefail", "-c", script)
	cmd.Dir = ".."
	cmd.Env = append(os.Environ(), "DESTDIR="+root, "PATH="+stubs+":"+root+"/usr/local/bin:"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		log, _ := os.ReadFile(filepath.Join(root, "noded.log"))
		t.Fatalf("%v\n%s\nnoded's log:\n%s", err, out, log)
	}
	t.Logf("took %s\n%s", time.Since(begin).Round(time.Second), out)

	text := string(out)
	if !strings.Contains(text, "\nhello from the sandbox\n") {
		t.Error("the preview did not answer")
	}
	if !strings.Contains(text, "\n1\n") {
		t.Error("the node reports no good backup")
	}
	_, after, _ := strings.Cut(text, "\nrestored ")
	if !strings.Contains(after, "\nAcme Inc\n") || strings.Contains(after, "Created after the backup") {
		t.Errorf("the organisations after the restore are wrong:\n%s", after)
	}
}
