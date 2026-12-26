package link

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// CertLifetime is short because there is no revocation list. A node renews
	// long before; see RenewAfter.
	CertLifetime = 30 * 24 * time.Hour
	caLifetime   = 10 * 365 * 24 * time.Hour
	// backdate tolerates a clock that is behind.
	backdate = time.Hour
)

// CellURI is the name of every cell in its certificates.
const CellURI = "spiffe://substrate/cell"

// NodeURI is the name of a node. It contains the credential epoch, so that the
// certificate of a machine that was replaced stops being accepted.
func NodeURI(nodeID string, epoch int64) string {
	return fmt.Sprintf("%s%s/%d", nodeURIPrefix, nodeID, epoch)
}

const nodeURIPrefix = "spiffe://substrate/node/"

// RefuseNode is for a node's connections to its cell, on top of the usual check
// of the server's name: another node must not pass for the cell, whatever
// address its certificate has.
func RefuseNode(cs tls.ConnectionState) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("the cell has no certificate")
	}
	for _, u := range cs.PeerCertificates[0].URIs {
		if strings.HasPrefix(u.String(), nodeURIPrefix) {
			return fmt.Errorf("the server is %s, not the cell", u)
		}
	}
	return nil
}

// CA issues the certificates of one cell and its nodes.
type CA struct {
	PEM  []byte
	Pool *x509.CertPool
	cert *x509.Certificate
	key  *ecdsa.PrivateKey

	mu     sync.Mutex
	client *tls.Certificate
}

// GenerateCA returns a new CA certificate and its key.
func GenerateCA(now time.Time) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := newSerial()
	if err != nil {
		return nil, nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "substrate node CA"},
		NotBefore: now.Add(-backdate), NotAfter: now.Add(caLifetime),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		return nil, nil, err
	}
	keyPEM, err = encodeKey(key)
	return encodeCert(der), keyPEM, err
}

func LoadCA(certFile, keyFile string) (*CA, error) {
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, err
	}
	return ParseCA(certPEM, keyPEM)
}

func ParseCA(certPEM, keyPEM []byte) (*CA, error) {
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("node CA: %w", err)
	}
	key, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
	if !ok || !pair.Leaf.IsCA {
		return nil, errors.New("node CA: want a CA certificate with an ECDSA key")
	}
	if time.Now().After(pair.Leaf.NotAfter) {
		return nil, fmt.Errorf("node CA: the certificate expired on %s", pair.Leaf.NotAfter.Format(time.DateOnly))
	}
	ca := &CA{PEM: certPEM, Pool: x509.NewCertPool(), cert: pair.Leaf, key: key}
	ca.Pool.AddCert(pair.Leaf)
	return ca, nil
}

// IssueNode signs a node's certificate request. Only the public key is taken
// from the request: the names in it are the node's own claims.
//
// apiAddr is certified as well, unless it is empty. The cell does not look at it;
// it lets an operator's tools connect. But the address is the node's own claim,
// and a node that claims the cell's would pass for the cell with every node that
// reaches it by IP address. So leave it out for machines that are not trusted.
func (ca *CA) IssueNode(csrPEM, nodeID string, epoch int64, apiAddr string) (string, error) {
	csr, err := parseCSR(csrPEM)
	if err != nil {
		return "", err
	}
	tpl := &x509.Certificate{Subject: pkix.Name{CommonName: nodeID}}
	if apiAddr != "" {
		host, _, err := net.SplitHostPort(apiAddr)
		if err != nil {
			return "", err
		}
		if ip := net.ParseIP(host); ip != nil {
			tpl.IPAddresses = []net.IP{ip}
		}
	}
	der, err := ca.issue(tpl, NodeURI(nodeID, epoch), csr.PublicKey)
	return string(encodeCert(der)), err
}

func (ca *CA) issue(tpl *x509.Certificate, uri string, pub any) ([]byte, error) {
	u, err := url.Parse(uri)
	if err != nil {
		return nil, err
	}
	if tpl.SerialNumber, err = newSerial(); err != nil {
		return nil, err
	}
	now := time.Now()
	tpl.URIs = []*url.URL{u}
	tpl.NotBefore, tpl.NotAfter = now.Add(-backdate), now.Add(CertLifetime)
	tpl.KeyUsage = x509.KeyUsageDigitalSignature
	tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	return x509.CreateCertificate(rand.Reader, tpl, ca.cert, pub, ca.key)
}

// ClientCertificate is what the cell shows its nodes. It lives in memory only.
func (ca *CA) ClientCertificate() (*tls.Certificate, error) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if ca.client != nil && time.Now().Before(RenewAfter(ca.client.Leaf)) {
		return ca.client, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := ca.issue(&x509.Certificate{Subject: pkix.Name{CommonName: "substrate cell"}}, CellURI, key.Public())
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	ca.client = &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
	return ca.client, nil
}

// RenewAfter is when two thirds of a certificate's life are over.
func RenewAfter(c *x509.Certificate) time.Time {
	return c.NotBefore.Add(c.NotAfter.Sub(c.NotBefore) * 2 / 3)
}

// ClientTLS is how the cell connects to one node. The node is recognised by its
// name in the certificate, not by its address, which can change hands.
func (ca *CA) ClientTLS(nodeID string, epoch int64) *tls.Config {
	want := NodeURI(nodeID, epoch)
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		// The standard check compares the certificate with the address. It is
		// replaced, not skipped: VerifyConnection runs on every handshake.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			return VerifyPeer(cs, ca.Pool, x509.ExtKeyUsageServerAuth, want)
		},
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return ca.ClientCertificate()
		},
	}
}

// VerifyPeer checks that the peer holds a certificate of the CA with the name uri.
func VerifyPeer(cs tls.ConnectionState, pool *x509.CertPool, usage x509.ExtKeyUsage, uri string) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("the peer has no certificate")
	}
	between := x509.NewCertPool()
	for _, c := range cs.PeerCertificates[1:] {
		between.AddCert(c)
	}
	leaf := cs.PeerCertificates[0]
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, Intermediates: between, KeyUsages: []x509.ExtKeyUsage{usage}}); err != nil {
		return err
	}
	if !slices.ContainsFunc(leaf.URIs, func(u *url.URL) bool { return u.String() == uri }) {
		return fmt.Errorf("the peer's certificate is not for %s", uri)
	}
	return nil
}

// ---- the node's half ----

// NewKey returns a private key in PEM.
func NewKey() ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return encodeKey(key)
}

// NewCSR asks for a certificate for the key.
func NewCSR(keyPEM []byte) (string, error) {
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return "", errors.New("no PEM data in the key")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return "", err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), nil
}

func parseCSR(csrPEM string) (*x509.CertificateRequest, error) {
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, errors.New("csr is not a PEM certificate request")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, err
	}
	if _, ok := csr.PublicKey.(*ecdsa.PublicKey); !ok {
		return nil, errors.New("csr: want an ECDSA key")
	}
	return csr, nil
}

// KeyHash identifies the key of a certificate request whose signature is valid.
func KeyHash(csrPEM string) (string, error) {
	csr, err := parseCSR(csrPEM)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(csr.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:]), nil
}

func newSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}

func encodeCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func encodeKey(key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), err
}
