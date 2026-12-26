package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
)

// A minimal HS256 JWT, so that no external library decides which algorithms are
// acceptable: only this one ever is.

const jwtHeader = `{"alg":"HS256","typ":"JWT"}`

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func sign(secret, payload string) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(payload))
	return mac.Sum(nil)
}

func mintJWT(secret string, claims any) (string, error) {
	// An empty HMAC key produces tokens anyone can forge; every caller must
	// supply a real secret (fail closed at the primitive, not just config).
	if secret == "" {
		return "", fmt.Errorf("auth: refusing to mint token under an empty secret")
	}
	body, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	payload := b64([]byte(jwtHeader)) + "." + b64(body)
	return payload + "." + b64(sign(secret, payload)), nil
}

// verifyJWT checks the signature and decodes the claims. The caller checks what
// they say.
func verifyJWT(secret, token string, claims any) error {
	if secret == "" {
		// Mirror of the mint-side guard: verification under an empty key
		// would accept attacker-signed tokens.
		return ErrBadToken
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ErrBadToken
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || !hmac.Equal(sig, sign(secret, parts[0]+"."+parts[1])) {
		return ErrBadToken
	}
	body, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || json.Unmarshal(body, claims) != nil {
		return ErrBadToken
	}
	return nil
}
