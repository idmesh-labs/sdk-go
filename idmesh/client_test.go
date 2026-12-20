package idmesh_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/idmesh/idmesh-go/idmesh"
	testutil "github.com/idmesh/idmesh-go/idmesh/testing"
)

const auth = "http://auth.local"

func mockClient(t *testing.T, transport idmesh.Transport) *idmesh.Client {
	t.Helper()
	client, err := idmesh.NewClientWithTransport(idmesh.Config{
		AuthorityURL: auth,
		ClientID:     "shop",
		RedirectURI:  "http://shop/cb",
	}, transport)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestConfigValidation(t *testing.T) {
	cases := []idmesh.Config{
		{AuthorityURL: "", ClientID: "x", RedirectURI: "y"},
		{AuthorityURL: "ftp://x", ClientID: "x", RedirectURI: "y"},
		{AuthorityURL: auth, ClientID: "", RedirectURI: "y"},
		{AuthorityURL: auth, ClientID: "x", RedirectURI: ""},
	}
	for _, c := range cases {
		if _, err := idmesh.NewClient(c); err == nil {
			t.Fatalf("expected validation error for %+v", c)
		}
	}
}

func TestBeginLogin(t *testing.T) {
	client := mockClient(t, testutil.MockTransport{})
	req, err := client.BeginLogin()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(req.URL, auth+"/oauth/authorize?") {
		t.Fatalf("unexpected URL %q", req.URL)
	}
	if !strings.Contains(req.URL, "code_challenge_method=S256") || !strings.Contains(req.URL, "code_challenge="+req.Challenge) {
		t.Fatalf("URL lacks PKCE parameters: %q", req.URL)
	}
	if !strings.Contains(req.URL, "state="+req.State) {
		t.Fatalf("URL lacks state: %q", req.URL)
	}
	if len(req.Verifier) != 43 {
		t.Fatalf("verifier length = %d", len(req.Verifier))
	}
}

func TestDiscovery(t *testing.T) {
	transport := testutil.MockTransport{Responses: map[string]idmesh.Response{
		"GET " + auth + "/.well-known/identity-node.json": {
			Status: 200,
			Body:   fmt.Sprintf(`{"node_id":"idm:s1.corp","display_name":"S1","keys":[],"endpoints":{"token":"%s/oauth/token"}}`, auth),
		},
	}}
	metadata, err := mockClient(t, transport).Discovery()
	if err != nil {
		t.Fatal(err)
	}
	if metadata.NodeID != "idm:s1.corp" || metadata.Endpoints["token"] != auth+"/oauth/token" {
		t.Fatalf("unexpected metadata: %+v", metadata)
	}
}

func TestExchangeCode(t *testing.T) {
	transport := testutil.MockTransport{Responses: map[string]idmesh.Response{
		"POST " + auth + "/oauth/token": {
			Status: 200,
			Body:   `{"access_token":"at-1","token_type":"Bearer","expires_in":600,"refresh_token":"rt-1"}`,
		},
	}}
	tokens, err := mockClient(t, transport).ExchangeCode("code-1", "verifier-1")
	if err != nil {
		t.Fatal(err)
	}
	if tokens.AccessToken != "at-1" || tokens.RefreshToken != "rt-1" || tokens.ExpiresIn != 600 {
		t.Fatalf("unexpected tokens: %+v", tokens)
	}
}

func TestTokenErrorSurfacesOAuthDetails(t *testing.T) {
	transport := testutil.MockTransport{Responses: map[string]idmesh.Response{
		"POST " + auth + "/oauth/token": {
			Status: 400,
			Body:   `{"error":"invalid_grant","error_description":"code expired"}`,
		},
	}}
	_, err := mockClient(t, transport).ExchangeCode("c", "v")
	if err == nil {
		t.Fatal("expected an error")
	}
	var apiErr *idmesh.ApiError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected ApiError, got %T", err)
	}
	if apiErr.Status != 400 || apiErr.Code != "invalid_grant" || !strings.Contains(apiErr.Error(), "code expired") {
		t.Fatalf("unexpected error: %v", apiErr)
	}
}

func TestUserinfo(t *testing.T) {
	transport := testutil.MockTransport{Responses: map[string]idmesh.Response{
		"GET " + auth + "/userinfo": {Status: 200, Body: `{"sub":"alice@s1.corp","email_verified":true}`},
	}}
	info, err := mockClient(t, transport).Userinfo("at-1")
	if err != nil {
		t.Fatal(err)
	}
	if info.Sub != "alice@s1.corp" || !info.EmailVerified {
		t.Fatalf("unexpected info: %+v", info)
	}
}

func TestRevoke(t *testing.T) {
	transport := testutil.MockTransport{Responses: map[string]idmesh.Response{
		"POST " + auth + "/oauth/revoke": {Status: 200, Body: ""},
	}}
	if err := mockClient(t, transport).Revoke("rt-1"); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyTokenEndToEnd(t *testing.T) {
	key, jwks := testKeys(t)
	jwksBody := fmt.Sprintf(`{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k1","use":"sig","x":"%s"}]}`, jwks.Keys[0].X)
	transport := testutil.MockTransport{Responses: map[string]idmesh.Response{
		"GET " + auth + "/.well-known/identity-node.json": {Status: 200, Body: `{"node_id":"idm:s1.corp","display_name":"S1","keys":[],"endpoints":{}}`},
		"GET " + auth + "/oauth/jwks.json":                {Status: 200, Body: jwksBody},
	}}
	token := signToken(t, key, "k1", `{"iss":"idm:s1.corp","aud":"shop","sub":"alice@s1.corp","exp":2000}`)
	claims, err := mockClient(t, transport).VerifyToken(token, idmesh.VerifyOptions{Audience: "shop", Now: 1500})
	if err != nil {
		t.Fatal(err)
	}
	if claims.Sub != "alice@s1.corp" || claims.Iss != "idm:s1.corp" {
		t.Fatalf("unexpected claims: %+v", claims)
	}
}

func TestAuthorizationBearer(t *testing.T) {
	if token, ok := idmesh.AuthorizationBearer("Bearer abc"); !ok || token != "abc" {
		t.Fatalf("unexpected result: %q %v", token, ok)
	}
	if _, ok := idmesh.AuthorizationBearer("Basic abc"); ok {
		t.Fatal("Basic must not yield a bearer token")
	}
	if _, ok := idmesh.AuthorizationBearer(""); ok {
		t.Fatal("empty header must not yield a bearer token")
	}
}

func TestEncodeQueryIsSorted(t *testing.T) {
	if got := idmesh.EncodeQuery(map[string]string{"b": "2", "a": "x y"}); got != "a=x+y&b=2" {
		t.Fatalf("EncodeQuery() = %q", got)
	}
}
