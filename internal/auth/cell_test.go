package auth

import (
	"errors"
	"testing"
	"time"
)

const cellSecret = "a-per-node-secret-issued-at-enrolment"

func newVerifier(node, secret string) *CellVerifier {
	v := NewCellVerifier(node)
	v.SetSecret(secret)
	return v
}

func TestCellAssertionIsSingleUseAndBoundToItsNode(t *testing.T) {
	claims := CellClaims{OrgID: "org_a", ProjectID: "prj_a", MaxSandboxes: 3, Scopes: []string{"*"}}
	tok, err := MintCellAssertion(cellSecret, "nd_1", claims, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	v := newVerifier("nd_1", cellSecret)
	p, err := v.Verify(tok)
	if err != nil || p.Kind != KindProject || p.OrgID != "org_a" || p.ProjectID != "prj_a" || p.MaxSandboxes != 3 {
		t.Fatalf("%+v, %v", p, err)
	}
	if _, err := v.Verify(tok); !errors.Is(err, ErrReplayed) {
		t.Errorf("replay: got %v", err)
	}
	if _, err := newVerifier("nd_2", cellSecret).Verify(tok); !errors.Is(err, ErrWrongAudience) {
		t.Errorf("another node: got %v", err)
	}
	if _, err := newVerifier("nd_1", "another secret").Verify(tok); !errors.Is(err, ErrBadToken) {
		t.Errorf("another secret: got %v", err)
	}
	if _, err := NewCellVerifier("nd_1").Verify(tok); !errors.Is(err, ErrBadToken) {
		t.Errorf("no secret installed: got %v", err)
	}
}

func TestCellAssertionLifetime(t *testing.T) {
	now := time.Now()
	base := func() CellClaims {
		return CellClaims{Audience: audience{"nd_1"}, ID: "j", OrgID: "org_a", Scopes: []string{"*"},
			IssuedAt: now.Unix(), ExpiresAt: now.Add(30 * time.Second).Unix()}
	}
	for name, edit := range map[string]func(*CellClaims){
		"expired":                  func(c *CellClaims) { c.ExpiresAt = now.Unix() },
		"valid for over a minute":  func(c *CellClaims) { c.ExpiresAt = now.Add(5 * time.Minute).Unix() },
		"from the future":          func(c *CellClaims) { c.IssuedAt = now.Add(20 * time.Second).Unix() },
		"older than the node":      func(c *CellClaims) { c.IssuedAt = now.Add(-10 * time.Second).Unix() },
		"no id":                    func(c *CellClaims) { c.ID = "" },
		"no org":                   func(c *CellClaims) { c.OrgID = "" },
		"no scopes":                func(c *CellClaims) { c.Scopes = nil },
		"negative quota":           func(c *CellClaims) { c.MaxSandboxes = -1 },
		"scopes without a sandbox": func(c *CellClaims) { c.Scopes = []string{"exec"} },
		"no audience":              func(c *CellClaims) { c.Audience = nil },
	} {
		c := base()
		edit(&c)
		tok, err := mintJWT(cellSecret, c)
		if err != nil {
			t.Fatal(err)
		}
		if p, err := newVerifier("nd_1", cellSecret).Verify(tok); err == nil {
			t.Errorf("%s: accepted as %+v", name, p)
		}
	}
	tok, _ := mintJWT(cellSecret, base())
	if _, err := newVerifier("nd_1", cellSecret).Verify(tok); err != nil {
		t.Errorf("the unedited assertion was refused: %v", err)
	}
	if _, err := MintCellAssertion(cellSecret, "nd_1", base(), 2*time.Minute); err == nil {
		t.Error("minted an assertion that no node would accept")
	}
}

func TestCellAssertionForAnEndUser(t *testing.T) {
	tok, _ := MintCellAssertion(cellSecret, "nd_1",
		CellClaims{OrgID: "org_a", ProjectID: "prj_a", SandboxID: "sb_1", Scopes: []string{"exec"}}, time.Second*30)
	p, err := newVerifier("nd_1", cellSecret).Verify(tok)
	if err != nil || p.Kind != KindSandbox || p.SandboxID != "sb_1" || !p.Can("exec") || p.Can("fs") {
		t.Fatalf("%+v, %v", p, err)
	}
}

// The replay table must forget expired ids, or it grows until every request is
// refused.
func TestReplayTableForgetsExpiredIDs(t *testing.T) {
	v := newVerifier("nd_1", cellSecret)
	now := time.Now()
	v.now = func() time.Time { return now }
	for range 100 {
		tok, _ := MintCellAssertion(cellSecret, "nd_1", CellClaims{OrgID: "o", Scopes: []string{"*"}}, 5*time.Second)
		if _, err := v.Verify(tok); err != nil {
			t.Fatal(err)
		}
	}
	now = now.Add(10 * time.Second)
	c := CellClaims{Audience: audience{"nd_1"}, ID: "later", OrgID: "o", Scopes: []string{"*"},
		IssuedAt: now.Unix(), ExpiresAt: now.Add(5 * time.Second).Unix()}
	tok, _ := mintJWT(cellSecret, c)
	if _, err := v.Verify(tok); err != nil {
		t.Fatal(err)
	}
	if n := len(v.seen); n != 1 {
		t.Fatalf("%d ids remembered, want 1", n)
	}
}

// A list audience is as valid as a string (RFC 7519 section 4.1.3).
func TestCellAssertionAcceptsStringAudience(t *testing.T) {
	now := time.Now()
	tok, _ := mintJWT(cellSecret, map[string]any{"aud": "nd_1", "jti": "x", "org": "o", "scopes": []string{"*"},
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix()})
	if _, err := newVerifier("nd_1", cellSecret).Verify(tok); err != nil {
		t.Fatal(err)
	}
}

func TestParsedSandboxTokenNamesItsOwnSandbox(t *testing.T) {
	tok, _ := MintSandboxToken("s", "substrate", "sb_1", []string{"exec"}, time.Hour)
	if c, err := ParseSandboxToken("s", tok); err != nil || c.Subject != "sb_1" {
		t.Fatalf("%+v, %v", c, err)
	}
	// Subject and audience must agree; nothing we mint has them differ.
	odd, _ := mintJWT("s", Claims{Subject: "sb_1", Audience: []string{"sandbox:sb_2"}, ExpiresAt: time.Now().Add(time.Hour).Unix()})
	if _, err := ParseSandboxToken("s", odd); !errors.Is(err, ErrWrongAudience) {
		t.Fatalf("got %v", err)
	}
}
