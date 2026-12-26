package link

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"strings"
	"testing"
	"time"
)

const node = "nd_0123456789abc"

func testCA(t *testing.T) *CA {
	t.Helper()
	cert, key, err := GenerateCA(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ParseCA(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func issue(t *testing.T, ca *CA, id string, epoch int64) *tls.Certificate {
	t.Helper()
	key, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	csr, err := NewCSR(key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := ca.IssueNode(csr, id, epoch, "127.0.0.1:8080")
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair([]byte(cert), key)
	if err != nil {
		t.Fatal(err)
	}
	return &pair
}

// The cell must only talk to the machine that holds the current credentials of
// the node it means, wherever that machine is.
func TestCellRecognisesItsNode(t *testing.T) {
	ca, other := testCA(t), testCA(t)
	for name, tc := range map[string]struct {
		cert *tls.Certificate
		ok   bool
	}{
		"the node":             {issue(t, ca, node, 2), true},
		"another node":         {issue(t, ca, "nd_zzzzzzzzzzzzz", 2), false},
		"the replaced machine": {issue(t, ca, node, 1), false},
		"another CA":           {issue(t, other, node, 2), false},
	} {
		t.Run(name, func(t *testing.T) {
			ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{*tc.cert}})
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				if c, err := ln.Accept(); err == nil {
					c.(*tls.Conn).Handshake()
					c.Close()
				}
			}()
			c, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			err = tls.Client(c, ca.ClientTLS(node, 2)).Handshake()
			if (err == nil) != tc.ok {
				t.Errorf("handshake: %v, want accepted = %v", err, tc.ok)
			}
		})
	}
}

func TestVerifyPeerNeedsACertificateWithTheName(t *testing.T) {
	ca := testCA(t)
	cell, err := ca.ClientCertificate()
	if err != nil {
		t.Fatal(err)
	}
	state := func(certs ...*tls.Certificate) (cs tls.ConnectionState) {
		for _, c := range certs {
			cs.PeerCertificates = append(cs.PeerCertificates, c.Leaf)
		}
		return cs
	}
	check := func(cs tls.ConnectionState) error {
		return VerifyPeer(cs, ca.Pool, x509.ExtKeyUsageClientAuth, CellURI)
	}
	if err := check(state(cell)); err != nil {
		t.Errorf("the cell was refused: %v", err)
	}
	if check(state()) == nil {
		t.Error("a peer without a certificate passed for the cell")
	}
	if check(state(issue(t, ca, node, 1))) == nil {
		t.Error("a node passed for the cell")
	}
}

// Names in a certificate request are the machine's own claims.
func TestIssuedNamesComeFromTheCell(t *testing.T) {
	cert := issue(t, testCA(t), node, 3).Leaf
	if len(cert.URIs) != 1 || cert.URIs[0].String() != NodeURI(node, 3) || len(cert.DNSNames) != 0 || cert.IsCA {
		t.Errorf("certificate for %v %v, CA = %v", cert.URIs, cert.DNSNames, cert.IsCA)
	}
	if d := RenewAfter(cert).Sub(cert.NotAfter); d > -7*24*time.Hour {
		t.Errorf("only %s are left to renew it in", -d)
	}
}

func TestTokensServeOnePurpose(t *testing.T) {
	master := strings.Repeat("m", 32)
	secret := NodeSecret(master, node, 1)
	toCell, err := NodeToken(secret, node)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyNodeToken(secret, node, toCell); err != nil {
		t.Errorf("own token refused: %v", err)
	}
	const sandbox = "sb_0123456789abc"
	preview, err := PreviewToken(secret, sandbox)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := VerifyPreviewToken(secret, preview); err != nil || id != sandbox {
		t.Errorf("preview token = %q, %v", id, err)
	}
	for name, err := range map[string]error{
		"for another node":            VerifyNodeToken(secret, "nd_zzzzzzzzzzzzz", toCell),
		"of the replaced machine":     VerifyNodeToken(NodeSecret(master, node, 2), node, toCell),
		"with another node's secret":  VerifyNodeToken(NodeSecret(master, "nd_zzzzzzzzzzzzz", 1), node, toCell),
		"preview used as node token":  VerifyNodeToken(secret, sandbox, preview),
		"without a secret":            VerifyNodeToken("", node, toCell),
		"node token used for preview": second(VerifyPreviewToken(secret, toCell)),
	} {
		if err == nil {
			t.Errorf("a token %s was accepted", name)
		}
	}
	if _, err := NodeToken("", node); err == nil {
		t.Error("signed with an empty secret")
	}
}

func second(_ string, err error) error { return err }

func TestFingerprint(t *testing.T) {
	base := Fingerprint("p", "t", "u", 512, 1, map[string]string{"A": "1", "B": "2"})
	if base != Fingerprint("p", "t", "u", 512, 1, map[string]string{"B": "2", "A": "1"}) {
		t.Error("depends on the order of the environment")
	}
	if Fingerprint("p", "t", "u", 512, 1, nil) != Fingerprint("p", "t", "u", 512, 1, map[string]string{}) {
		t.Error("an empty environment differs from none")
	}
	for _, other := range []string{
		Fingerprint("p2", "t", "u", 512, 1, map[string]string{"A": "1", "B": "2"}),
		Fingerprint("p", "t", "u2", 512, 1, map[string]string{"A": "1", "B": "2"}),
		Fingerprint("p", "t", "u", 512, 1, map[string]string{"A": "1", "B": "3"}),
	} {
		if other == base {
			t.Error("different requests look alike")
		}
	}
}

// issue certifies 127.0.0.1, which here is the address of the cell too. The usual
// check of a server's name lets that node pass, so nodes need RefuseNode.
func TestANodeCannotPassForTheCell(t *testing.T) {
	ca := testCA(t)
	cert := issue(t, ca, node, 1)
	if _, err := cert.Leaf.Verify(x509.VerifyOptions{Roots: ca.Pool, DNSName: "127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	cell, err := ca.ClientCertificate()
	if err != nil {
		t.Fatal(err)
	}
	peer := func(c *x509.Certificate) tls.ConnectionState {
		return tls.ConnectionState{PeerCertificates: []*x509.Certificate{c}}
	}
	if RefuseNode(peer(cert.Leaf)) == nil || RefuseNode(tls.ConnectionState{}) == nil {
		t.Error("a node, or nobody, was taken for the cell")
	}
	if err := RefuseNode(peer(cell.Leaf)); err != nil {
		t.Errorf("the cell was refused: %v", err)
	}
}
