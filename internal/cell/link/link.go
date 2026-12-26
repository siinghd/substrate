// Package link is what a cell and its nodes have in common: the messages they
// exchange, the credentials they prove themselves with, and the names in their
// certificates.
//
// Both directions carry two independent proofs. TLS certificates of the cell's
// private CA say which machine is at the other end. On top of that every request
// is signed with a secret that only the cell and that one node know.
package link

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/substrate-sh/substrate/internal/auth"
)

const (
	// NodeHeader names the node that calls the cell. The bearer token proves it.
	NodeHeader = "X-Substrate-Node"
	// PreviewHeader marks a preview request that the cell's gateway passes on,
	// and proves that the cell sent it.
	PreviewHeader = "X-Substrate-Preview"
	// PreviewClientHeader is the visitor's address on such a request.
	PreviewClientHeader = "X-Substrate-Preview-Client"

	// HeartbeatEvery is how often a node reports.
	HeartbeatEvery = 15 * time.Second

	tokenTTL = time.Minute
)

// NodeSecret derives the secret of one node from the cell's master secret.
// Raising epoch replaces it, which locks out whoever holds the previous one.
func NodeSecret(master, nodeID string, epoch int64) string {
	return subkey(master, fmt.Sprintf("node/%s/%d", nodeID, epoch))
}

// AssertionSecret signs what the cell tells a node about a tenant's request.
//
// Each purpose has a key of its own, so that a token made for one can never be
// used for another.
func AssertionSecret(nodeSecret string) string { return subkey(nodeSecret, "assertion") }

func subkey(secret, purpose string) string {
	if secret == "" {
		return "" // every signer and verifier refuses an empty key
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(purpose))
	return hex.EncodeToString(mac.Sum(nil))
}

// NodeToken authenticates one request of a node to its cell.
func NodeToken(nodeSecret, nodeID string) (string, error) {
	return auth.MintSandboxToken(subkey(nodeSecret, "to-cell"), "substrate-node", nodeID, []string{"node"}, tokenTTL)
}

func VerifyNodeToken(nodeSecret, nodeID, token string) error {
	_, err := auth.VerifySandboxToken(subkey(nodeSecret, "to-cell"), token, nodeID)
	return err
}

// PreviewToken lets one preview request for sandboxID through to its node.
func PreviewToken(nodeSecret, sandboxID string) (string, error) {
	return auth.MintSandboxToken(subkey(nodeSecret, "preview"), "substrate-cell", sandboxID, []string{"preview"}, tokenTTL)
}

// VerifyPreviewToken returns the sandbox the token is for.
func VerifyPreviewToken(nodeSecret, token string) (string, error) {
	cl, err := auth.ParseSandboxToken(subkey(nodeSecret, "preview"), token)
	if err != nil {
		return "", err
	}
	return cl.Subject, nil
}

// ---- messages ----

type EnrollRequest struct {
	Token  string `json:"token"`
	NodeID string `json:"node_id"`
	// CSR is a PEM certificate request. The machine keeps its private key.
	CSR     string `json:"csr"`
	Name    string `json:"name"`
	Region  string `json:"region"`
	Tier    string `json:"tier"`
	APIAddr string `json:"api_addr"`
	Version string `json:"version"`
}

type EnrollResponse struct {
	NodeID string `json:"node_id"`
	Secret string `json:"secret"`
	Epoch  int64  `json:"epoch"`
	// Certificate and CA are empty if the cell runs without TLS (development).
	Certificate string `json:"certificate,omitempty"`
	CA          string `json:"ca,omitempty"`
}

type RenewRequest struct {
	CSR string `json:"csr"`
}

type RenewResponse struct {
	Certificate string `json:"certificate"`
}

// Heartbeat is the state of a node.
type Heartbeat struct {
	APIAddr string `json:"api_addr"`
	Tier    string `json:"tier"`
	Version string `json:"version"`
	// MemTotalMiB is what the node accepts in sandbox memory, overcommit
	// included. MemAvailableMiB is what the host has free; -1 if unknown.
	MemTotalMiB     int      `json:"mem_total_mib"`
	MemAllocMiB     int      `json:"mem_alloc_mib"`
	MemAvailableMiB int      `json:"mem_available_mib"`
	LiveSandboxes   int      `json:"live_sandboxes"`
	Templates       []string `json:"templates"`
	Images          []string `json:"images"`
	// Orgs are the organisations the node knows, for which it wants to hear
	// whether they are suspended.
	Orgs []string `json:"orgs"`
	// Sandboxes is every sandbox on the node that is not destroyed. The cell takes
	// what is missing for gone, so null ("not known") is not an empty list.
	Sandboxes []Sandbox `json:"sandboxes"`
	// UsageThrough, in Unix milliseconds, says that the cell has been sent all
	// usage up to then. 0 means not known. Invoices wait for it.
	UsageThrough int64 `json:"usage_through,omitempty"`
}

// Sandbox is one sandbox as its node sees it.
type Sandbox struct {
	ID              string    `json:"id"`
	OrgID           string    `json:"org_id"`
	ProjectID       string    `json:"project_id"`
	TemplateID      string    `json:"template_id"`
	ExternalUserID  string    `json:"external_user_id,omitempty"`
	State           string    `json:"state"`
	Error           string    `json:"error,omitempty"`
	MemMiB          int       `json:"mem_mib"`
	VCPUs           int       `json:"vcpus"`
	TTLIdleSecs     int       `json:"ttl_idle_secs"`
	TTLAbsoluteSecs int       `json:"ttl_absolute_secs"`
	CreatedAt       time.Time `json:"created_at"`
	// Spec is Fingerprint of the request that created it.
	Spec string `json:"spec"`
}

type HeartbeatReply struct {
	// Destroy lists sandboxes that must not exist any more.
	Destroy []string `json:"destroy,omitempty"`
	// Suspended maps those of the reported organisations that are suspended to
	// the reason. The others are not.
	Suspended map[string]string `json:"suspended,omitempty"`
}

// Report carries usage and events of a node's sandboxes to the cell, which bills
// from them.
type Report struct {
	Usage  []Usage `json:"usage,omitempty"`
	Events []Event `json:"events,omitempty"`
}

type Usage struct {
	SandboxID string `json:"sandbox_id"`
	TSMillis  int64  `json:"ts"`
	CPUUS     int64  `json:"cpu_us"`
	MemPeakKB int64  `json:"mem_peak_kb"`
	RxBytes   int64  `json:"rx_bytes"`
	TxBytes   int64  `json:"tx_bytes"`
	Running   bool   `json:"running"`
	IntervalS int64  `json:"interval_s"`
}

type Event struct {
	ID        string          `json:"id"`
	TSMillis  int64           `json:"ts"`
	SandboxID string          `json:"sandbox_id"`
	Type      string          `json:"type"`
	Data      json.RawMessage `json:"data,omitempty"`
}

type ReportReply struct {
	// Unknown lists sandboxes the cell does not know as this node's. Their
	// records were not stored and may be sent again.
	Unknown []string `json:"unknown,omitempty"`
}

// Fingerprint identifies what a create request asked for. The cell uses it to
// recognise a sandbox whose creation it never saw confirmed.
func Fingerprint(projectID, templateID, externalUserID string, memMiB, vcpus int, env map[string]string) string {
	if len(env) == 0 {
		env = nil // absent and empty are the same request
	}
	b, err := json.Marshal([]any{projectID, templateID, externalUserID, memMiB, vcpus, env}) // map keys are sorted
	if err != nil {
		panic(err) // strings and integers always encode
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
