package idmesh

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
)

// Pkce is a proof key pair for the authorization code flow (RFC 7636).
// The verifier stays in the caller's session; only the challenge is sent.
type Pkce struct {
	Verifier  string
	Challenge string
}

// NewPkce generates a random 256-bit verifier and its S256 challenge.
func NewPkce() (Pkce, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return Pkce{}, err
	}
	verifier := base64.RawURLEncoding.EncodeToString(raw)
	return Pkce{Verifier: verifier, Challenge: ChallengeFor(verifier)}, nil
}

// ChallengeFor computes BASE64URL(SHA256(ASCII(verifier))) without padding.
func ChallengeFor(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
