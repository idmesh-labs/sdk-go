# sdk-go documentation

The Go SDK for host systems integrating with an idmesh authority. Standard
library only (`crypto/ed25519`, `net/http`, `encoding/json`).

- [API reference](api.md) - every exported type and function
- [Repository README](https://github.com/idmesh-labs/sdk-go/blob/main/README.md) -
  quick start, API table, errors
- [`idmesh/client.go`](https://github.com/idmesh-labs/sdk-go/blob/main/idmesh/client.go) -
  `Client`, discovery, PKCE login, token calls, userinfo, `VerifyToken`
- [`idmesh/jwt.go`](https://github.com/idmesh-labs/sdk-go/blob/main/idmesh/jwt.go) -
  decode, EdDSA verification, claims
- [`idmesh/jwks.go`](https://github.com/idmesh-labs/sdk-go/blob/main/idmesh/jwks.go) -
  JWK/JWKS parsing and key selection
- [`idmesh/pkce.go`](https://github.com/idmesh-labs/sdk-go/blob/main/idmesh/pkce.go) -
  RFC 7636 helpers
- [`idmesh/federation.go`](https://github.com/idmesh-labs/sdk-go/blob/main/idmesh/federation.go) -
  federation client
- [`idmesh/transport.go`](https://github.com/idmesh-labs/sdk-go/blob/main/idmesh/transport.go) -
  `Transport` seam and helpers
- [`idmesh/testing/mock.go`](https://github.com/idmesh-labs/sdk-go/blob/main/idmesh/testing/mock.go) -
  `MockTransport` (package `testutil`)

## Tests

`go test ./...` - PKCE, JWT accept/reject cases, client calls, federation and
the shared conformance corpus in
[`tests/vectors`](https://github.com/idmesh-labs/sdk-go/tree/main/tests/vectors).

## Family

[spec](https://idmesh-labs.github.io/spec/) ·
[authority](https://idmesh-labs.github.io/authority/) ·
Docs: [idmesh](https://idmesh-labs.github.io/idmesh/).
