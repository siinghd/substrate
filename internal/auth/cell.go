package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
)

// CellAssertionHeader carries the cell's statement of who a request is for.
const CellAssertionHeader = "X-Substrate-Cell-Assertion"

// MaxCellAssertionTTL is the longest life an assertion may claim. It bounds how
// long a node has to remember assertion ids to refuse a replay.
const MaxCellAssertionTTL = 60 * time.Second

// maxClockSkew is how far ahead of this node the cell's clock may be.
const maxClockSkew = 10 * time.Second

var (
	ErrReplayed     = errors.New("auth: assertion was already used")
	ErrBadAssertion = errors.New("auth: invalid cell assertion")
)

// CellClaims is what a cell asserts about one request it forwards to a node.
//
// The cell authenticates tenants; the node trusts only this statement of the
// result, signed with a secret the two share.
type CellClaims struct {
	Audience  audience `json:"aud"` // the node id
	IssuedAt  int64    `json:"iat"`
	ExpiresAt int64    `json:"exp"`
	// ID makes the assertion single-use. It must be random per request.
	ID string `json:"jti"`

	OrgID     string `json:"org"`
	ProjectID string `json:"project,omitempty"`
	// SandboxID, when set, confines the request to one sandbox.
	SandboxID string `json:"sandbox_id,omitempty"`
	// MaxSandboxes is the project's quota; 0 leaves only the node's own limit.
	MaxSandboxes int `json:"max_sandboxes,omitempty"`
	// Scopes is ["*"] for an API key, or the scopes of an end user's token, in
	// which case SandboxID is required.
	Scopes []string `json:"scopes"`
	// TokenEpoch is the epo claim of the end user's token. The node compares it
	// with the sandbox's, so that revoking tokens there also works through a
	// cell. A cell that leaves it out is locked out after the first revocation.
	TokenEpoch int64 `json:"epo,omitempty"`
}

// audience accepts both forms RFC 7519 allows: a string or a list of them.
type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		*a = audience{one}
		return nil
	}
	return json.Unmarshal(b, (*[]string)(a))
}

// MintCellAssertion signs c for nodeID, valid for ttl from now. It fills in the
// audience and times, and an id if c has none.
func MintCellAssertion(secret, nodeID string, c CellClaims, ttl time.Duration) (string, error) {
	if ttl <= 0 || ttl > MaxCellAssertionTTL {
		return "", fmt.Errorf("auth: assertion lifetime must be within %s", MaxCellAssertionTTL)
	}
	if c.ID == "" {
		id, err := NewAPIKey("as")
		if err != nil {
			return "", err
		}
		c.ID = id
	}
	now := time.Now()
	c.Audience = audience{nodeID}
	c.IssuedAt = now.Unix()
	c.ExpiresAt = now.Add(ttl).Unix()
	return mintJWT(secret, c)
}

// maxRememberedAssertions bounds the replay table. It is far above what one node
// serves within an assertion's lifetime.
const maxRememberedAssertions = 1 << 19

// CellVerifier checks assertions addressed to one node.
type CellVerifier struct {
	nodeID  string
	started time.Time
	now     func() time.Time

	mu     sync.Mutex
	secret string
	seen   map[string]int64 // assertion id -> expiry, unix seconds
	swept  int64
}

// NewCellVerifier returns a verifier that refuses everything until SetSecret.
func NewCellVerifier(nodeID string) *CellVerifier {
	return &CellVerifier{nodeID: nodeID, started: time.Now(), now: time.Now, seen: map[string]int64{}}
}

// SetSecret installs the secret issued to this node at enrolment.
func (v *CellVerifier) SetSecret(secret string) {
	v.mu.Lock()
	v.secret = secret
	v.mu.Unlock()
}

// Verify accepts an assertion once and returns the principal it describes.
func (v *CellVerifier) Verify(token string) (*Principal, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	var c CellClaims
	if err := verifyJWT(v.secret, token, &c); err != nil {
		return nil, err
	}
	if v.nodeID == "" || !slices.Contains(c.Audience, v.nodeID) {
		return nil, ErrWrongAudience
	}
	now := v.now()
	switch {
	case now.Unix() >= c.ExpiresAt:
		return nil, ErrExpired
	case c.ExpiresAt-c.IssuedAt > int64(MaxCellAssertionTTL/time.Second):
		return nil, fmt.Errorf("%w: it is valid for longer than %s", ErrBadAssertion, MaxCellAssertionTTL)
	case c.IssuedAt > now.Add(maxClockSkew).Unix():
		return nil, fmt.Errorf("%w: it was issued in the future; check the clocks", ErrBadAssertion)
	case c.IssuedAt < v.started.Unix():
		// The ids used before a restart are forgotten, so an assertion that old
		// cannot be shown to be fresh.
		return nil, fmt.Errorf("%w: it predates this node's start", ErrBadAssertion)
	}
	p, err := c.principal()
	if err != nil {
		return nil, err
	}
	if err := v.useOnce(c.ID, c.ExpiresAt, now.Unix()); err != nil {
		return nil, err
	}
	return p, nil
}

func (c *CellClaims) principal() (*Principal, error) {
	switch {
	case c.ID == "" || len(c.ID) > 128:
		return nil, fmt.Errorf("%w: jti is missing or too long", ErrBadAssertion)
	case c.OrgID == "":
		return nil, fmt.Errorf("%w: org is missing", ErrBadAssertion)
	case c.MaxSandboxes < 0:
		return nil, fmt.Errorf("%w: max_sandboxes is negative", ErrBadAssertion)
	case len(c.Scopes) == 0:
		// Reading "no scopes" as "all of them" would turn a cell bug into
		// full access.
		return nil, fmt.Errorf(`%w: scopes is missing (use ["*"] for an API key)`, ErrBadAssertion)
	}
	p := &Principal{
		Kind: KindOrg, OrgID: c.OrgID, ProjectID: c.ProjectID, SandboxID: c.SandboxID,
		Scopes: c.Scopes, MaxSandboxes: c.MaxSandboxes, TokenEpoch: c.TokenEpoch,
	}
	switch {
	case !slices.Contains(c.Scopes, "*"):
		if c.SandboxID == "" {
			return nil, fmt.Errorf("%w: limited scopes need a sandbox_id", ErrBadAssertion)
		}
		p.Kind = KindSandbox
	case c.ProjectID != "":
		p.Kind = KindProject
	}
	return p, nil
}

// useOnce records an assertion id, or refuses it if it is already recorded.
func (v *CellVerifier) useOnce(id string, expires, now int64) error {
	if _, used := v.seen[id]; used {
		return ErrReplayed
	}
	// Once a second is enough, and keeps the scan off the path of most requests.
	if now > v.swept {
		v.swept = now
		for k, exp := range v.seen {
			if now >= exp {
				delete(v.seen, k)
			}
		}
	}
	if len(v.seen) >= maxRememberedAssertions {
		return fmt.Errorf("%w: too many assertions in flight", ErrBadAssertion)
	}
	v.seen[id] = expires
	return nil
}
