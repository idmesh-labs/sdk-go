package idmesh

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// EDDSA is the only JWT algorithm accepted by idmesh.
const EDDSA = "EdDSA"

// Header is the decoded JOSE header.
type Header struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

// Claims are the claims idmesh authorities issue. Aud is a single string;
// a token with an array audience fails to decode.
type Claims struct {
	Iss   string   `json:"iss"`
	Sub   string   `json:"sub"`
	Aud   string   `json:"aud"`
	Exp   int64    `json:"exp"`
	Iat   int64    `json:"iat"`
	Nbf   int64    `json:"nbf"`
	Jti   string   `json:"jti"`
	Nonce string   `json:"nonce"`
	Acr   string   `json:"acr"`
	Amr   []string `json:"amr"`
	Link  []string `json:"link"`
}

// DecodedJWT is a parsed but not yet verified token.
type DecodedJWT struct {
	Header       Header
	Claims       Claims
	SigningInput string
	Signature    []byte
}

// VerifyOptions controls signature and claim validation.
type VerifyOptions struct {
	Issuer           string
	Audience         string
	Now              int64
	ClockSkewSeconds int
	AllowMissingExp  bool
	Nonce            string
}

// DecodeJWT splits and decodes a compact JWS without verifying it.
// Never trust its output before VerifyJWT succeeds.
func DecodeJWT(token string) (DecodedJWT, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return DecodedJWT{}, errString("idmesh: malformed JWT")
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return DecodedJWT{}, errString("idmesh: malformed JWT header")
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return DecodedJWT{}, errString("idmesh: malformed JWT payload")
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return DecodedJWT{}, errString("idmesh: malformed JWT signature")
	}
	var header Header
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return DecodedJWT{}, errString("idmesh: malformed JWT header")
	}
	var claims Claims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return DecodedJWT{}, fmt.Errorf("idmesh: malformed JWT payload: %w", err)
	}
	return DecodedJWT{
		Header:       header,
		Claims:       claims,
		SigningInput: parts[0] + "." + parts[1],
		Signature:    signature,
	}, nil
}

// VerifyJWT verifies the EdDSA signature against the JWKS and validates claims.
func VerifyJWT(token string, jwks JWKS, opts VerifyOptions) (Claims, error) {
	decoded, err := DecodeJWT(token)
	if err != nil {
		return Claims{}, err
	}
	if decoded.Header.Alg != EDDSA {
		return Claims{}, fmt.Errorf("idmesh: unsupported JWT algorithm %q", decoded.Header.Alg)
	}
	key, err := jwks.SigningKey(decoded.Header.Kid)
	if err != nil {
		return Claims{}, err
	}
	if !ed25519.Verify(key, []byte(decoded.SigningInput), decoded.Signature) {
		return Claims{}, errString("idmesh: invalid JWT signature")
	}
	if err := ValidateClaims(decoded.Claims, opts); err != nil {
		return Claims{}, err
	}
	return decoded.Claims, nil
}

// ValidateClaims checks issuer, audience, expiry, not-before, issued-at and
// nonce. A clock skew of 300 seconds is used when ClockSkewSeconds is zero.
func ValidateClaims(claims Claims, opts VerifyOptions) error {
	now := opts.Now
	if now == 0 {
		now = time.Now().Unix()
	}
	skew := int64(opts.ClockSkewSeconds)
	if opts.ClockSkewSeconds == 0 {
		skew = 300
	}
	if opts.Issuer != "" && claims.Iss != opts.Issuer {
		return fmt.Errorf("idmesh: invalid issuer %q", claims.Iss)
	}
	if opts.Audience != "" && claims.Aud != opts.Audience {
		return fmt.Errorf("idmesh: invalid audience %q", claims.Aud)
	}
	if !opts.AllowMissingExp && claims.Exp == 0 {
		return errString("idmesh: missing exp claim")
	}
	if claims.Exp != 0 && now > claims.Exp+skew {
		return errString("idmesh: token expired")
	}
	if claims.Nbf != 0 && now+skew < claims.Nbf {
		return errString("idmesh: token not yet valid")
	}
	if claims.Iat != 0 && claims.Iat > now+skew {
		return errString("idmesh: token issued in the future")
	}
	if opts.Nonce != "" && claims.Nonce != opts.Nonce {
		return errString("idmesh: invalid nonce")
	}
	return nil
}
