# idmesh-sdk-go

The Go SDK for integrating a Go system with an idmesh authority: login, token
verification, federation helpers and a test transport. Standard library only
(`crypto/ed25519`, `net/http`, `encoding/json`).

## Layout

```
idmesh/
  config.go       Config, ResolveConfig, validation
  client.go       Client: discovery, PKCE login, token calls, userinfo, verify
  pkce.go         RFC 7636 verifier and S256 challenge
  jwt.go          JWT decode, EdDSA verification, claim validation
  jwks.go         JWK/JWKS parsing and Ed25519 key selection
  federation.go   peer-authenticated federation client
  transport.go    Transport, net/http transport, query/error helpers
  errors.go       ApiError
  testing/mock.go MockTransport (package testutil)
```

## Check

```sh
go vet ./...
go test ./...
```

## Quick start

```go
package main

import (
	"log"

	"github.com/idmesh/idmesh-go/idmesh"
)

func main() {
	client, err := idmesh.NewClient(idmesh.Config{
		AuthorityURL: "http://10.20.30.40:8080",
		ClientID:     "shop",
		RedirectURI:  "http://shop.corp/callback",
	})
	if err != nil {
		log.Fatal(err)
	}

	// 1. Redirect the browser; keep State and Verifier in the session.
	login, err := client.BeginLogin()
	if err != nil {
		log.Fatal(err)
	}
	log.Println(login.URL, login.State, login.Verifier)

	// 2. In the callback:
	tokens, err := client.ExchangeCode(code, verifier)
	if err != nil {
		log.Fatal(err)
	}

	// 3. Verify against the authority JWKS.
	claims, err := client.VerifyToken(tokens.AccessToken, idmesh.VerifyOptions{Audience: "shop"})
	if err != nil {
		log.Fatal(err)
	}
	log.Println(claims.Sub)
}
```

## API

### Config

| Field | Default | Meaning |
| --- | --- | --- |
| `AuthorityURL` | required | Base URL, trailing slashes stripped |
| `ClientID` | required | Registered relying system |
| `ClientSecret` | `""` | Optional for confidential clients |
| `RedirectURI` | required | Exact registered callback |
| `Scopes` | `["openid", "profile"]` | Requested scopes |
| `TimeoutSeconds` | `15` | HTTP timeout |
| `ClockSkewSeconds` | `300` | Claim validation skew |

### Client

| Method | Description |
| --- | --- |
| `NewClient(config)` | Validates and builds a client with `HTTPTransport` |
| `NewClientWithTransport(config, transport)` | Custom transport (tests) |
| `DiscoveryURL()` / `Discovery()` | Node metadata |
| `BeginLogin()` | PKCE authorization request (URL, state, verifier) |
| `ExchangeCode(code, verifier)` | Redeem the code |
| `Refresh(refreshToken)` | Rotate a token set |
| `Revoke(token)` | RFC 7009 revocation |
| `Userinfo(accessToken)` | UserInfo claims |
| `FetchJWKS()` | Download public keys |
| `VerifyToken(token, opts)` | Verify signature and claims (issuer auto-detected) |

### Token verification

`DecodeJWT` parses without verifying. `VerifyJWT` requires an `EdDSA` header,
checks the signature against the JWKS key selected by `kid`, then validates
issuer, audience, expiry, not-before, issued-at and nonce. `alg: none`, HS256 and
unknown `kid` values are rejected.

### Federation

```go
fed := idmesh.NewFederationClient(idmesh.FederationConfig{
	AuthorityURL: "http://10.20.30.41:8080",
	NodeID:       "idm:s2.corp",
	PeerToken:    "idmp_...",
})
page, err := fed.PullEvents(0, 100)
links, err := fed.ListLinks("alice@s1.corp")
keys, err := fed.FetchKeys()
bundle, err := fed.PullRevocations()
```

Push signing lives in the authority, which owns the node key; the SDK provides
the authenticated pull side and JSON types.

### Errors

Non-2xx responses return `*idmesh.ApiError` with `Status`, `Code` and
`Description` (usable with `errors.As`).

## Testing

`testutil.MockTransport` serves canned responses keyed by `"METHOD url"`:

```go
transport := testutil.MockTransport{Responses: map[string]idmesh.Response{
	"GET http://auth.local/oauth/jwks.json": {Status: 200, Body: `{"keys":[]}`},
}}
```

## Security notes

- Keep `State` and the PKCE verifier server-side per login attempt.
- Always verify tokens (never `DecodeJWT` alone) before trusting claims.
- Compare `Aud` with your own client id and check `Acr`/`Amr` for MFA policy.
- Use TLS or a trusted VPN between the host system and the authority.

## Documentation

- [SDK integration](../docs/sdk-integration.md)
- [Protocol](../docs/protocol.md)
- OpenAPI contract: [idmesh-spec](../idmesh-spec/openapi)
