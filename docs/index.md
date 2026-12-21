# sdk-go documentation

The Go SDK for host systems integrating with an idmesh authority. Standard
library only (`crypto/ed25519`, `net/http`, `encoding/json`).

## Start here

- [README](../README.md) - quick start, API table, errors
- [`idmesh/client.go`](../idmesh/client.go) - `Client`, discovery, PKCE login,
  token calls, userinfo, `VerifyToken`
- [`idmesh/jwt.go`](../idmesh/jwt.go) - decode, EdDSA verification, claims
- [`idmesh/jwks.go`](../idmesh/jwks.go) - JWK/JWKS parsing and key selection
- [`idmesh/pkce.go`](../idmesh/pkce.go) - RFC 7636 helpers
- [`idmesh/federation.go`](../idmesh/federation.go) - federation client
- [`idmesh/transport.go`](../idmesh/transport.go) - `Transport` seam and helpers
- [`idmesh/testing/mock.go`](../idmesh/testing/mock.go) - `MockTransport`
  (package `testutil`)

## Tests

`go test ./...` - PKCE, JWT accept/reject cases, client calls, federation and
the shared conformance corpus in [`tests/vectors`](../tests/vectors).

## Family

[spec](https://github.com/idmesh-labs/spec) ·
[authority](https://github.com/idmesh-labs/authority) ·
Docs: [idmesh](https://github.com/idmesh-labs/idmesh).
