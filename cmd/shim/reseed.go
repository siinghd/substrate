package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/substrate-sh/substrate/internal/proto"
)

func (s *server) handleReseed(stream *proto.Stream, first proto.Frame) {
	defer stream.Close()
	var ack proto.ReseedAck
	req, err := proto.Decode[proto.Reseed](first.Payload)
	if err == nil {
		ack, err = s.reseed(req)
	}
	if err != nil {
		ack = proto.ReseedAck{Error: err.Error()}
	}
	stream.SendFin(proto.OpReseedAck, proto.Encode(ack))
}

// reseed gives the sandbox a new identity. Any failure is reported: the caller
// must not go on with a sandbox that may still carry the old one. Unlike guestd
// it leaves clock and kernel RNG alone: here both belong to the host.
func (s *server) reseed(req proto.Reseed) (proto.ReseedAck, error) {
	s.reseedMu.Lock()
	defer s.reseedMu.Unlock()
	fail := func(what string, err error) (proto.ReseedAck, error) {
		return proto.ReseedAck{}, fmt.Errorf("%s: %s", what, errText(err))
	}
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return fail("machine-id", err)
	}
	id := hex.EncodeToString(b)
	etc := filepath.Join(s.root, "etc")
	if err := os.MkdirAll(etc, 0o755); err != nil {
		return fail("machine-id", err)
	}
	if err := os.WriteFile(filepath.Join(etc, "machine-id"), []byte(id+"\n"), 0o644); err != nil {
		return fail("machine-id", err)
	}
	fingerprint, err := renewSSHHostKeys(s.root)
	if err != nil {
		return fail("ssh host keys", err)
	}
	run := filepath.Join(s.root, "run/substrate")
	if err := os.MkdirAll(run, 0o755); err != nil {
		return fail("vmgenid", err)
	}
	if err := os.WriteFile(filepath.Join(run, "vmgenid"), []byte(req.VMGenID+"\n"), 0o644); err != nil {
		return fail("vmgenid", err)
	}
	return proto.ReseedAck{MachineID: id, SSHFingerprint: fingerprint}, nil
}

// renewSSHHostKeys replaces the host keys if the image has any, and returns the
// new fingerprint. The new keys are complete before an old one is touched, so a
// failure never leaves sshd without keys.
func renewSSHHostKeys(root string) (string, error) {
	dir := filepath.Join(root, "etc/ssh")
	old, err := filepath.Glob(filepath.Join(dir, "ssh_host_*_key*"))
	if err != nil || len(old) == 0 {
		return "", err
	}
	tmp, err := os.MkdirTemp(dir, ".reseed-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	fresh := filepath.Join(tmp, "etc/ssh")
	if err := os.MkdirAll(fresh, 0o700); err != nil {
		return "", err
	}
	if out, err := exec.Command("ssh-keygen", "-A", "-f", tmp).CombinedOutput(); err != nil {
		return "", fmt.Errorf("ssh-keygen: %v: %s", err, strings.TrimSpace(string(out)))
	}
	keys, err := os.ReadDir(fresh)
	if err != nil {
		return "", err
	}
	if len(keys) == 0 {
		return "", fmt.Errorf("ssh-keygen created no keys")
	}
	replaced := map[string]bool{}
	for _, k := range keys {
		dst := filepath.Join(dir, k.Name())
		if err := os.Rename(filepath.Join(fresh, k.Name()), dst); err != nil {
			return "", err
		}
		replaced[dst] = true
	}
	for _, f := range old {
		if !replaced[f] { // a key type ssh-keygen no longer makes
			if err := os.Remove(f); err != nil {
				return "", err
			}
		}
	}
	out, err := exec.Command("ssh-keygen", "-lf", filepath.Join(dir, "ssh_host_ed25519_key.pub")).Output()
	if err != nil {
		return "", fmt.Errorf("ssh-keygen fingerprint: %w", err)
	}
	fields := strings.Fields(string(out))
	if len(fields) < 2 {
		return "", fmt.Errorf("ssh-keygen printed no fingerprint")
	}
	return fields[1], nil
}
