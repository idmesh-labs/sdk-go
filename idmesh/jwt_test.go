package idmesh_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/idmesh/idmesh-go/idmesh"
)

func testKeys(t *testing.T) (ed25519.PrivateKey, idmesh.JWKS) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwks := idmesh.JWKS{Keys: []idmesh.JWK{{
		Kty: "OKP",
		Crv: "Ed25519",
		Kid: "k1",
		Use: "sig",
		X:   base64.RawURLEncoding.EncodeToString(pub),
	}}}
	return priv, jwks
}

func signToken(t *testing.T, key ed25519.PrivateKey, kid, claims string) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","typ":"JWT","kid":"` + kid + `"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(claims))
	input := header + "." + payload
	signature := ed25519.Sign(key, []byte(input))
	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func TestVerifyValidToken(t *testing.T) {
	key, jwks := testKeys(t)
	token := signToken(t, key, "k1", `{"iss":"idm:s1.corp","sub":"alice@s1.corp","aud":"s2.corp","exp":2000,"amr":["pwd","otp"]}`)
	claims, err := idmesh.VerifyJWT(token, jwks, idmesh.VerifyOptions{
		Issuer:   "idm:s1.corp",
		Audience: "s2.corp",
		Now:      1500,
	})
	if err != nil {
		t.Fatal(err)
	}
	if claims.Sub != "alice@s1.corp" || len(claims.Amr) != 2 {
		t.Fatalf("unexpected claims: %+v", claims)
	}
}

func TestRejectExpiredToken(t *testing.T) {
	key, jwks := testKeys(t)
	token := signToken(t, key, "k1", `{"exp":1000}`)
	_, err := idmesh.VerifyJWT(token, jwks, idmesh.VerifyOptions{Now: 5000})
	if err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expected an expiry error, got %v", err)
	}
}

func TestRejectWrongAudience(t *testing.T) {
	key, jwks := testKeys(t)
	token := signToken(t, key, "k1", `{"aud":"other","exp":2000}`)
	_, err := idmesh.VerifyJWT(token, jwks, idmesh.VerifyOptions{Audience: "s2.corp", Now: 1500})
	if err == nil || !strings.Contains(err.Error(), "audience") {
		t.Fatalf("expected an audience error, got %v", err)
	}
}

func TestRejectWrongIssuer(t *testing.T) {
	key, jwks := testKeys(t)
	token := signToken(t, key, "k1", `{"iss":"idm:evil","exp":2000}`)
	_, err := idmesh.VerifyJWT(token, jwks, idmesh.VerifyOptions{Issuer: "idm:s1.corp", Now: 1500})
	if err == nil || !strings.Contains(err.Error(), "issuer") {
		t.Fatalf("expected an issuer error, got %v", err)
	}
}

func TestRejectTamperedPayload(t *testing.T) {
	key, jwks := testKeys(t)
	token := signToken(t, key, "k1", `{"sub":"alice","exp":2000}`)
	parts := strings.Split(token, ".")
	other := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"mallory","exp":2000}`))
	_, err := idmesh.VerifyJWT(parts[0]+"."+other+"."+parts[2], jwks, idmesh.VerifyOptions{Now: 1500})
	if err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("expected a signature error, got %v", err)
	}
}

func TestRejectUnknownKid(t *testing.T) {
	key, jwks := testKeys(t)
	token := signToken(t, key, "other", `{"exp":2000}`)
	_, err := idmesh.VerifyJWT(token, jwks, idmesh.VerifyOptions{Now: 1500})
	if err == nil || !strings.Contains(err.Error(), "no signing key") {
		t.Fatalf("expected a missing key error, got %v", err)
	}
}

func TestRejectUnsupportedAlg(t *testing.T) {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"exp":2000}`))
	_, err := idmesh.VerifyJWT(header+"."+payload+".c2ln", idmesh.JWKS{}, idmesh.VerifyOptions{})
	if err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("expected an unsupported algorithm error, got %v", err)
	}
}

func TestValidateClaims(t *testing.T) {
	claims := idmesh.Claims{Exp: 2000, Nbf: 1800, Nonce: "n-1"}
	if err := idmesh.ValidateClaims(claims, idmesh.VerifyOptions{Now: 1400}); err == nil || !strings.Contains(err.Error(), "not yet valid") {
		t.Fatalf("expected not yet valid, got %v", err)
	}
	if err := idmesh.ValidateClaims(claims, idmesh.VerifyOptions{Now: 1900, Nonce: "wrong"}); err == nil || !strings.Contains(err.Error(), "nonce") {
		t.Fatalf("expected a nonce error, got %v", err)
	}
	if err := idmesh.ValidateClaims(claims, idmesh.VerifyOptions{Now: 1900, Nonce: "n-1"}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}
