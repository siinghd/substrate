// Package auth implements the three credential grades (plan §6.4):
// org API keys (sk_), project keys (pk_), and short-lived sandbox-scoped JWTs
// whose audience is exactly one sandbox_id — the credential handed to
// end-user agents. It never lets a sandbox token see the fleet.
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

var (
	ErrBadToken      = errors.New("auth: invalid token")
	ErrExpired       = errors.New("auth: token expired")
	ErrScope         = errors.New("auth: scope not granted")
	ErrWrongAudience = errors.New("auth: token audience mismatch")
)

type Kind string

const (
	KindOrg     Kind = "org"
	KindProject Kind = "project"
	KindSandbox Kind = "sandbox"
	// KindAdmin provisions tenants. It is NOT stored in the database: it is a
	// single out-of-band secret, so a database compromise cannot mint one and
	// there is no admin row for a tenant-scoped bug to reach.
	KindAdmin Kind = "admin"
)

// Principal is the authenticated caller.
type Principal struct {
	Kind      Kind
	OrgID     string
	ProjectID string // project keys + sandbox tokens
	// SandboxID, when set, is the only sandbox the principal may touch. Always
	// set for sandbox tokens.
	SandboxID string
	Scopes    []string // sandbox tokens: exec, fs, ports
	// ExpiresAt is when a sandbox token ends. A token minted from it must not
	// outlive it.
	ExpiresAt time.Time
	// TokenEpoch is the epoch a sandbox token was minted in; see Claims.
	TokenEpoch int64
	// MaxSandboxes is the project quota a cell asserted; 0 means it named none.
	MaxSandboxes int
}

// Key identifies the principal for rate limits. All tokens of one sandbox share
// it, whatever their scopes: otherwise minting tokens would raise the limit.
func (p *Principal) Key() string {
	return strings.Join([]string{string(p.Kind), p.OrgID, p.ProjectID, p.SandboxID}, ":")
}

// IdempotencyKey identifies the principal for stored responses. Unlike Key it
// tells apart tokens with different scopes, because a replay skips the checks of
// the handler: a narrow token could otherwise be given the answer to a request
// that only a broader one may make. The epoch does the same for tokens from
// before and after a revocation.
func (p *Principal) IdempotencyKey() string {
	if p.Kind != KindSandbox {
		return p.Key()
	}
	scopes := slices.Clone(p.Scopes)
	slices.Sort(scopes)
	return fmt.Sprintf("%s:%d:%q", p.Key(), p.TokenEpoch, slices.Compact(scopes))
}

func (p *Principal) Can(scope string) bool {
	if p.Kind != KindSandbox {
		return true
	}
	for _, s := range p.Scopes {
		if s == scope || s == "*" {
			return true
		}
	}
	return false
}

// NewAPIKey mints a tenant credential. 160 bits from crypto/rand: these are
// bearer secrets with no rate limit in front of the hash lookup, so they must
// be unguessable rather than merely unique.
func NewAPIKey(prefix string) (string, error) {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate api key: %w", err)
	}
	return prefix + "_" + hex.EncodeToString(b), nil
}

// ConstantTimeEqual compares two secrets without leaking their common prefix
// through timing. Used for the admin key, which is compared on every admin
// request and can be retried for free.
func ConstantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func HashKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return fmt.Sprintf("%x", sum)
}

// ---- sandbox tokens (audience-bound per RFC 8707) ----

type Claims struct {
	Issuer    string   `json:"iss"`
	Subject   string   `json:"sub"` // sandbox_id
	Audience  []string `json:"aud"`
	Scopes    []string `json:"scp"`
	ExpiresAt int64    `json:"exp"`
	IssuedAt  int64    `json:"iat"`
	// Epoch is the sandbox's token_epoch at minting. Raising the sandbox's
	// revokes every token minted before, so whoever accepts a token must compare
	// the two. Tokens from before the claim existed read as 0, the initial epoch.
	Epoch int64 `json:"epo,omitempty"`
}

func sandboxAudience(sandboxID string) string { return "sandbox:" + sandboxID }

// MintSandboxToken mints a token of epoch 0, for a subject whose tokens have
// never been revoked.
func MintSandboxToken(secret, issuer, sandboxID string, scopes []string, ttl time.Duration) (string, error) {
	return MintSandboxTokenUntil(secret, issuer, sandboxID, scopes, time.Now().Add(ttl))
}

// MintSandboxTokenUntil is MintSandboxToken with an absolute expiry, so that a
// token derived from another one can end at exactly the same moment.
func MintSandboxTokenUntil(secret, issuer, sandboxID string, scopes []string, expires time.Time) (string, error) {
	return MintSandboxTokenInEpoch(secret, issuer, sandboxID, 0, scopes, expires)
}

// MintSandboxTokenInEpoch mints a token that is good while the sandbox's
// token_epoch is epoch.
func MintSandboxTokenInEpoch(secret, issuer, sandboxID string, epoch int64, scopes []string, expires time.Time) (string, error) {
	return mintJWT(secret, Claims{
		Issuer: issuer, Subject: sandboxID,
		Audience:  []string{sandboxAudience(sandboxID)},
		Scopes:    scopes,
		IssuedAt:  time.Now().Unix(),
		ExpiresAt: expires.Unix(),
		Epoch:     epoch,
	})
}

// ParseSandboxToken verifies a token and reports which sandbox it is for. The
// caller must check that the request is about that sandbox, and that the token's
// epoch is still the sandbox's.
func ParseSandboxToken(secret, token string) (*Claims, error) {
	var cl Claims
	if err := verifyJWT(secret, token, &cl); err != nil {
		return nil, err
	}
	if time.Now().Unix() > cl.ExpiresAt {
		return nil, ErrExpired
	}
	if cl.Subject == "" || !slices.Contains(cl.Audience, sandboxAudience(cl.Subject)) {
		return nil, ErrWrongAudience
	}
	return &cl, nil
}

// VerifySandboxToken is ParseSandboxToken for a request about sandboxID.
func VerifySandboxToken(secret, token, sandboxID string) (*Claims, error) {
	cl, err := ParseSandboxToken(secret, token)
	if err != nil {
		return nil, err
	}
	if cl.Subject != sandboxID {
		return nil, ErrWrongAudience
	}
	return cl, nil
}
