package idmesh

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
)

// JWK is one JSON Web Key. idmesh uses OKP/Ed25519 for signing.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
}

// JWKS is a JSON Web Key Set.
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// ParseJWKS decodes a JWKS document.
func ParseJWKS(body string) (JWKS, error) {
	var set JWKS
	if err := json.Unmarshal([]byte(body), &set); err != nil {
		return JWKS{}, fmt.Errorf("idmesh: invalid JWKS: %w", err)
	}
	return set, nil
}

// SigningKey returns the Ed25519 verification key for a key id.
// An empty kid selects the first Ed25519 signing key.
func (j JWKS) SigningKey(kid string) (ed25519.PublicKey, error) {
	for _, key := range j.Keys {
		if key.Kty != "OKP" || key.Crv != "Ed25519" {
			continue
		}
		if key.Use != "" && key.Use != "sig" {
			continue
		}
		if kid != "" && key.Kid != kid {
			continue
		}
		raw, err := base64.RawURLEncoding.DecodeString(key.X)
		if err != nil {
			return nil, fmt.Errorf("idmesh: invalid JWK x: %w", err)
		}
		if len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("idmesh: invalid Ed25519 key length %d", len(raw))
		}
		return ed25519.PublicKey(raw), nil
	}
	if kid != "" {
		return nil, fmt.Errorf("idmesh: no signing key for kid %q", kid)
	}
	return nil, errString("idmesh: no Ed25519 signing key in JWKS")
}
