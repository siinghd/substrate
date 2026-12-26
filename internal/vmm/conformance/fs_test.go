package conformance

import (
	"bytes"
	"crypto/md5"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/proto"
	"github.com/substrate-sh/substrate/internal/vmm"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func md5hex(b []byte) string {
	h := md5.Sum(b)
	return hex.EncodeToString(h[:])
}

func modeOf(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Lstat(path)
	must(t, err)
	return fi.Mode()
}

func TestReadWrite(t *testing.T) {
	eachAgent(t, func(t *testing.T, a *running) {
		s := a.session()
		dir := t.TempDir()
		path := filepath.Join(dir, "new/deep/big.bin")
		data := make([]byte, 3<<20+777)
		rand.Read(data)
		must(t, s.Fs().Write(t.Context(), path, data, false))
		got, err := s.Fs().Read(t.Context(), path, 0, 0)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("read back %d bytes, %v", len(got), err)
		}
		got, err = s.Fs().Read(t.Context(), path, 1<<20-5, 1<<20+10)
		if err != nil || !bytes.Equal(got, data[1<<20-5:2<<20+5]) {
			t.Fatalf("window: %d bytes, %v", len(got), err)
		}
		// The agent was started with umask 077, which must not show.
		if m := modeOf(t, path); m != 0o644 {
			t.Errorf("new file has mode %v", m)
		}
		if m := modeOf(t, filepath.Dir(path)).Perm(); m != 0o755 {
			t.Errorf("new directory has mode %v", m)
		}

		must(t, s.Fs().Write(t.Context(), path, []byte("a"), false))
		must(t, s.Fs().Write(t.Context(), path, []byte("b"), true))
		must(t, s.Fs().Write(t.Context(), filepath.Join(dir, "appended"), []byte("c"), true))
		if b, _ := os.ReadFile(path); string(b) != "ab" {
			t.Errorf("append: %q", b)
		}
		if m := modeOf(t, filepath.Join(dir, "appended")); m != 0o644 {
			t.Errorf("file created by append has mode %v", m)
		}
		must(t, s.Fs().Write(t.Context(), path, []byte{}, false))
		if b, err := os.ReadFile(path); err != nil || len(b) != 0 {
			t.Errorf("empty write left %q, %v", b, err)
		}
	})
}

// TestOverwriteKeepsTheFile: replacing by rename must not lose what belongs to
// the file rather than its content.
func TestOverwriteKeepsTheFile(t *testing.T) {
	eachAgent(t, func(t *testing.T, a *running) {
		s := a.session()
		dir := t.TempDir()
		script, link := filepath.Join(dir, "run.sh"), filepath.Join(dir, "link")
		must(t, os.WriteFile(script, []byte("old"), 0o755))
		must(t, os.Symlink("run.sh", link))
		must(t, s.Fs().Write(t.Context(), link, []byte("new"), false))
		if b, _ := os.ReadFile(script); string(b) != "new" {
			t.Errorf("the link's target holds %q", b)
		}
		if m := modeOf(t, link); m&os.ModeSymlink == 0 {
			t.Error("the link was replaced by a file")
		}
		if m := modeOf(t, script); m != 0o755 {
			t.Errorf("mode became %v", m)
		}
		if err := s.Fs().Write(t.Context(), dir, []byte("x"), false); err == nil || !strings.Contains(err.Error(), "is a directory") {
			t.Errorf("write to a directory: %v", err)
		}
		if err := s.Fs().Write(t.Context(), "/dev/null", []byte("x"), false); err == nil {
			t.Error("a device was accepted as the target of a replacing write")
		}
	})
}

// TestConcurrentWrites: a fixed temporary name let two uploads of one file mix.
func TestConcurrentWrites(t *testing.T) {
	eachAgent(t, func(t *testing.T, a *running) {
		s := a.session()
		dir := t.TempDir()
		path := filepath.Join(dir, "f")
		var wg sync.WaitGroup
		for i := range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := s.Fs().Write(t.Context(), path, bytes.Repeat([]byte{byte('a' + i)}, 1<<20+i), false); err != nil {
					t.Error(err)
				}
			}()
		}
		wg.Wait()
		b, err := os.ReadFile(path)
		must(t, err)
		if want := 1<<20 + int(b[0]-'a'); len(b) != want || len(bytes.Trim(b, string(b[:1]))) != 0 {
			t.Errorf("mixed content: %d bytes starting with %q", len(b), b[0])
		}
		if e, _ := os.ReadDir(dir); len(e) != 1 {
			t.Errorf("temporary files left behind: %v", e)
		}
	})
}

// TestInterruptedUpload: whatever arrived before the connection dropped used to
// replace the file.
func TestInterruptedUpload(t *testing.T) {
	eachAgent(t, func(t *testing.T, a *running) {
		dir := t.TempDir()
		path := filepath.Join(dir, "f")
		must(t, os.WriteFile(path, []byte("ORIGINAL"), 0o644))
		upload := func(length int64) (*proto.Mux, *proto.Stream) {
			mux := proto.NewMux(a.dial(), true)
			go func() {
				for {
					st, err := mux.Accept()
					if err != nil {
						return
					}
					st.Close()
				}
			}()
			st, err := mux.Open(proto.OpFsReq, proto.Encode(proto.FsRequest{Op: "write", Path: path, Length: length}))
			must(t, err)
			must(t, st.SendBinary(proto.OpFsData, []byte("partial")))
			return mux, st
		}

		mux, _ := upload(0) // an older host does not announce the length
		mux.Close()
		time.Sleep(500 * time.Millisecond)

		mux, st := upload(100)
		defer mux.Close()
		must(t, st.CloseWrite())
		f, err := st.Recv()
		must(t, err)
		if resp, err := proto.Decode[proto.FsResponse](f.Payload); err != nil || resp.OK {
			t.Errorf("a short upload was accepted: %+v, %v", resp, err)
		}

		if b, _ := os.ReadFile(path); string(b) != "ORIGINAL" {
			t.Errorf("the file now holds %q", b)
		}
		if e, _ := os.ReadDir(dir); len(e) != 1 {
			t.Errorf("temporary files left behind: %v", e)
		}
	})
}

func TestDirectories(t *testing.T) {
	eachAgent(t, func(t *testing.T, a *running) {
		s := a.session()
		dir := t.TempDir()
		must(t, s.Fs().Mkdir(t.Context(), filepath.Join(dir, "m/n")))
		must(t, os.WriteFile(filepath.Join(dir, "z"), []byte("12345"), 0o644))
		must(t, os.WriteFile(filepath.Join(dir, "B"), nil, 0o644))
		must(t, os.Symlink("m", filepath.Join(dir, "link")))

		got, err := s.Fs().List(t.Context(), dir)
		must(t, err)
		var names []string
		for _, e := range got {
			names = append(names, fmt.Sprintf("%s:%v", e.Name, e.Dir))
		}
		if want := []string{"B:false", "link:false", "m:true", "z:false"}; !slices.Equal(names, want) {
			t.Errorf("list = %v, want %v", names, want)
		}
		if e, err := s.Fs().Stat(t.Context(), filepath.Join(dir, "z")); err != nil || *e != (proto.FsEntry{Name: "z", Size: 5}) {
			t.Errorf("stat = %+v, %v", e, err)
		}

		// Removing a link leaves its target.
		must(t, s.Fs().Remove(t.Context(), filepath.Join(dir, "link")))
		if _, err := os.Stat(filepath.Join(dir, "m/n")); err != nil {
			t.Errorf("removing a link removed its target: %v", err)
		}
		must(t, s.Fs().Remove(t.Context(), filepath.Join(dir, "m")))

		missing := filepath.Join(dir, "missing")
		_, readErr := s.Fs().Read(t.Context(), missing, 0, 0)
		_, listErr := s.Fs().List(t.Context(), missing)
		_, statErr := s.Fs().Stat(t.Context(), missing)
		for op, err := range map[string]error{"read": readErr, "list": listErr, "stat": statErr,
			"remove": s.Fs().Remove(t.Context(), missing)} {
			if err == nil || err.Error() != "guest fs: no such file or directory" {
				t.Errorf("%s of a missing path: %v", op, err)
			}
		}
	})
}

// TestHugeListing: 2000 names of 255 control characters take several frames' worth
// of JSON, and a response that cannot be sent left the host waiting.
func TestHugeListing(t *testing.T) {
	eachAgent(t, func(t *testing.T, a *running) {
		dir := t.TempDir()
		for i := range 2100 {
			name := fmt.Sprintf("%04d", i) + strings.Repeat("\x01", 240)
			must(t, os.WriteFile(filepath.Join(dir, name), nil, 0o644))
		}
		got, err := a.session().Fs().List(t.Context(), dir)
		if err != nil || len(got) == 0 || len(got) > 2000 {
			t.Fatalf("%d entries, %v", len(got), err)
		}
	})
}

// TestPorts: guestd announced loopback-only listeners, and new ones up to a
// minute late.
func TestPorts(t *testing.T) {
	eachAgent(t, func(t *testing.T, a *running) {
		listen := func(addr string) int {
			ln, err := net.Listen("tcp4", addr)
			must(t, err)
			t.Cleanup(func() { ln.Close() })
			return ln.Addr().(*net.TCPAddr).Port
		}
		s := a.session()
		_, err := s.WaitPorts(10 * time.Second)
		must(t, err)
		private := listen("127.0.0.2:0")
		public := listen("0.0.0.0:0")
		has := func(port int) bool {
			ports, _ := s.WaitPorts(0)
			return slices.Contains(ports, vmm.PortInfo{Port: port, Proto: "tcp"})
		}
		eventually(t, 10*time.Second, "a new public listener is announced", func() bool { return has(public) })
		if has(private) {
			t.Error("a loopback-only listener was announced")
		}
	})
}

func identitySession(t *testing.T, ag agent) (string, *vmm.GuestSession) {
	t.Helper()
	if ag.bin() == "" {
		t.Skip("SUBSTRATE_GUESTD_BIN is not set")
	}
	dir, sock := t.TempDir(), filepath.Join(t.TempDir(), "a.sock")
	return dir, start(t, ag.bin(), sock, ag.identity(sock, dir)).session()
}

func TestReseed(t *testing.T) {
	for _, ag := range agents {
		t.Run(ag.name, func(t *testing.T) {
			dir, s := identitySession(t, ag)
			first, err := s.Reseed("gen-1", 30*time.Second)
			must(t, err)
			second, err := s.Reseed("gen-2", 30*time.Second)
			must(t, err)
			if first.MachineID == second.MachineID {
				t.Error("two reseeds gave the same machine id")
			}
			if first.SSHFingerprint != "" {
				t.Error("an image without ssh host keys got some")
			}
			for file, want := range map[string]string{"etc/machine-id": second.MachineID, "run/substrate/vmgenid": "gen-2"} {
				if b, err := os.ReadFile(filepath.Join(dir, file)); string(b) != want+"\n" {
					t.Errorf("%s holds %q, %v", file, b, err)
				}
			}
		})
	}
}

func TestReseedReplacesSSHHostKeys(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("no ssh-keygen")
	}
	for _, ag := range agents {
		t.Run(ag.name, func(t *testing.T) {
			dir, s := identitySession(t, ag)
			ssh := filepath.Join(dir, "etc/ssh")
			must(t, os.MkdirAll(ssh, 0o755))
			for _, f := range []string{"ssh_host_ed25519_key", "ssh_host_dsa_key", "sshd_config"} {
				must(t, os.WriteFile(filepath.Join(ssh, f), []byte("frozen"), 0o600))
			}
			ack, err := s.Reseed("g", 60*time.Second)
			must(t, err)
			if !strings.HasPrefix(ack.SSHFingerprint, "SHA256:") {
				t.Errorf("fingerprint %q", ack.SSHFingerprint)
			}
			entries, _ := os.ReadDir(ssh)
			for _, e := range entries {
				b, _ := os.ReadFile(filepath.Join(ssh, e.Name()))
				if frozen := string(b) == "frozen"; frozen != (e.Name() == "sshd_config") {
					t.Errorf("%s: kept its content: %v", e.Name(), frozen)
				}
			}
		})
	}
}

// TestReseedFailureIsReported: it was reported as success, so a guest went into
// service with the identity of the snapshot.
func TestReseedFailureIsReported(t *testing.T) {
	for _, ag := range agents {
		t.Run(ag.name, func(t *testing.T) {
			dir, s := identitySession(t, ag)
			// A directory in the way fails for root too, unlike permissions.
			must(t, os.MkdirAll(filepath.Join(dir, "etc/machine-id"), 0o755))
			if ack, err := s.Reseed("g", 30*time.Second); err == nil {
				t.Errorf("reseed succeeded: %+v", ack)
			} else if !strings.Contains(err.Error(), "machine-id: is a directory") {
				t.Errorf("error %v", err)
			}
		})
	}
}
