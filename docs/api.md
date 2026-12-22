# API reference

Module `github.com/idmesh/idmesh-go/idmesh`; test helpers in
`github.com/idmesh/idmesh-go/idmesh/testing` (package `testutil`).

## Configuration and client

```go
type Config struct {
	AuthorityURL     string
	ClientID         string
	ClientSecret     string
	RedirectURI      string
	Scopes           []string
	TimeoutSeconds   int
	ClockSkewSeconds int
}
```

| Function / method | Returns |
| --- | --- |
| `ResolveConfig(Config)` | `ResolvedConfig` with defaults (`openid profile`, 15s, 300s) |
| `ResolvedConfig.Validate()` | `error` |
| `NewClient(Config)` | `(*Client, error)` with `HTTPTransport` |
| `NewClientWithTransport(Config, Transport)` | `(*Client, error)` |
| `Client.Endpoint(path)` | `string` |
| `Client.DiscoveryURL()` / `Discovery()` | metadata endpoint / `(NodeMetadata, error)` |
| `Client.BeginLogin()` | `(LoginRequest, error)` |
| `Client.ExchangeCode(code, verifier)` | `(TokenSet, error)` |
| `Client.Refresh(refreshToken)` | `(TokenSet, error)` |
| `Client.Revoke(token)` | `error` |
| `Client.Userinfo(accessToken)` | `(UserInfo, error)` |
| `Client.FetchJWKS()` | `(JWKS, error)` |
| `Client.VerifyToken(token, VerifyOptions)` | `(Claims, error)` |

Types: `NodeMetadata`, `TokenSet`, `UserInfo`, `LoginRequest`.

## Transport

```go
type Transport interface {
	Get(url string, headers map[string]string) (*Response, error)
	Post(url string, headers map[string]string, body string) (*Response, error)
}
```

`Response{Status, Body}` · `HTTPTransport{Timeout}` · `NewHTTPTransport(timeout)`
· `EncodeQuery(map[string]string) string` · `CheckResponse(*Response) (string, error)`
· `testutil.MockTransport{Responses map[string]Response}` (keys `"METHOD url"`).

## PKCE and JWT

| Function | Returns |
| --- | --- |
| `NewPkce()` | `(Pkce, error)` |
| `ChallengeFor(verifier)` | `string` |
| `DecodeJWT(token)` | `(DecodedJWT, error)` |
| `VerifyJWT(token, JWKS, VerifyOptions)` | `(Claims, error)` |
| `ValidateClaims(Claims, VerifyOptions)` | `error` |
| `AuthorizationBearer(header)` | `(string, bool)` |

`VerifyOptions{Issuer, Audience, Now, ClockSkewSeconds, AllowMissingExp, Nonce}`
· `Claims{Iss, Sub, Aud, Exp, Iat, Nbf, Jti, Nonce, Acr, Amr, Link}` · constant
`EDDSA`.

## JWKS

```go
ParseJWKS(body string) (JWKS, error)
(JWKS) SigningKey(kid string) (ed25519.PublicKey, error)
```

`JWK{Kty, Crv, X, Kid, Alg, Use}`.

## Federation

```go
NewFederationClient(FederationConfig) *FederationClient
NewFederationClientWithTransport(FederationConfig, Transport) *FederationClient
```

| Method | Returns |
| --- | --- |
| `PullEvents(since, limit)` | `(EventPage, error)` |
| `PullRevocations()` | `(string, error)` |
| `FetchKeys()` | `(NodeKeys, error)` |
| `ListLinks(fqid)` | `([]Link, error)` |

`FederationConfig{AuthorityURL, NodeID, PeerToken, TimeoutSeconds}` ·
`Event{Seq, Prev, Type, Issuer, Iat, Payload, Sig}`.

## Errors

`*ApiError{Status, Code, Description}` implements `error`; use `errors.As`.
