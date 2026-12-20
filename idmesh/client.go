package idmesh

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"time"
)

// NodeMetadata is the discovery document of an authority.
type NodeMetadata struct {
	NodeID              string            `json:"node_id"`
	DisplayName         string            `json:"display_name"`
	Keys                []JWK             `json:"keys"`
	Endpoints           map[string]string `json:"endpoints"`
	MaxStalenessSeconds int64             `json:"max_staleness_seconds"`
}

// TokenSet is an OAuth token response.
type TokenSet struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
	Scope        string `json:"scope"`
}

// UserInfo is the standard subset of /userinfo claims.
type UserInfo struct {
	Sub               string `json:"sub"`
	Name              string `json:"name"`
	Email             string `json:"email"`
	EmailVerified     bool   `json:"email_verified"`
	PreferredUsername string `json:"preferred_username"`
}

// LoginRequest is what a caller keeps between redirect and callback.
type LoginRequest struct {
	URL       string
	State     string
	Verifier  string
	Challenge string
}

// Client talks to an idmesh authority on behalf of one relying system.
type Client struct {
	Config    ResolvedConfig
	Transport Transport
}

// NewClient builds a client with the default net/http transport.
func NewClient(c Config) (*Client, error) {
	resolved := ResolveConfig(c)
	if err := resolved.Validate(); err != nil {
		return nil, err
	}
	return &Client{
		Config:    resolved,
		Transport: NewHTTPTransport(time.Duration(resolved.TimeoutSeconds) * time.Second),
	}, nil
}

// NewClientWithTransport builds a client with a custom transport (tests).
func NewClientWithTransport(c Config, transport Transport) (*Client, error) {
	resolved := ResolveConfig(c)
	if err := resolved.Validate(); err != nil {
		return nil, err
	}
	return &Client{Config: resolved, Transport: transport}, nil
}

// Endpoint joins the authority base URL with an absolute path.
func (c *Client) Endpoint(path string) string {
	return c.Config.AuthorityURL + path
}

// DiscoveryURL returns the node metadata endpoint.
func (c *Client) DiscoveryURL() string {
	return c.Endpoint("/.well-known/identity-node.json")
}

// Discovery fetches the node metadata.
func (c *Client) Discovery() (NodeMetadata, error) {
	resp, err := c.Transport.Get(c.DiscoveryURL(), map[string]string{"Accept": "application/json"})
	if err != nil {
		return NodeMetadata{}, err
	}
	body, err := CheckResponse(resp)
	if err != nil {
		return NodeMetadata{}, err
	}
	var metadata NodeMetadata
	if err := json.Unmarshal([]byte(body), &metadata); err != nil {
		return NodeMetadata{}, err
	}
	return metadata, nil
}

// BeginLogin starts an authorization code flow with PKCE.
// Keep Verifier and State in the user session, then redirect to URL.
func (c *Client) BeginLogin() (LoginRequest, error) {
	pkce, err := NewPkce()
	if err != nil {
		return LoginRequest{}, err
	}
	stateBytes := make([]byte, 16)
	if _, err := rand.Read(stateBytes); err != nil {
		return LoginRequest{}, err
	}
	state := base64.RawURLEncoding.EncodeToString(stateBytes)
	params := map[string]string{
		"response_type":         "code",
		"client_id":             c.Config.ClientID,
		"redirect_uri":          c.Config.RedirectURI,
		"state":                 state,
		"scope":                 strings.Join(c.Config.Scopes, " "),
		"code_challenge":        pkce.Challenge,
		"code_challenge_method": "S256",
	}
	return LoginRequest{
		URL:       c.Endpoint("/oauth/authorize") + "?" + EncodeQuery(params),
		State:     state,
		Verifier:  pkce.Verifier,
		Challenge: pkce.Challenge,
	}, nil
}

// ExchangeCode redeems an authorization code with its PKCE verifier.
func (c *Client) ExchangeCode(code, verifier string) (TokenSet, error) {
	return c.tokenRequest(map[string]string{
		"grant_type":    "authorization_code",
		"code":          code,
		"redirect_uri":  c.Config.RedirectURI,
		"client_id":     c.Config.ClientID,
		"code_verifier": verifier,
	})
}

// Refresh exchanges a refresh token for a new token set.
func (c *Client) Refresh(refreshToken string) (TokenSet, error) {
	return c.tokenRequest(map[string]string{
		"grant_type":    "refresh_token",
		"refresh_token": refreshToken,
		"client_id":     c.Config.ClientID,
	})
}

func (c *Client) tokenRequest(form map[string]string) (TokenSet, error) {
	data := url.Values{}
	for key, value := range form {
		data.Set(key, value)
	}
	if c.Config.ClientSecret != "" {
		data.Set("client_secret", c.Config.ClientSecret)
	}
	resp, err := c.Transport.Post(c.Endpoint("/oauth/token"), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
		"Accept":       "application/json",
	}, data.Encode())
	if err != nil {
		return TokenSet{}, err
	}
	body, err := CheckResponse(resp)
	if err != nil {
		return TokenSet{}, err
	}
	var tokens TokenSet
	if err := json.Unmarshal([]byte(body), &tokens); err != nil {
		return TokenSet{}, err
	}
	return tokens, nil
}

// Revoke invalidates an access or refresh token (RFC 7009).
func (c *Client) Revoke(token string) error {
	data := url.Values{}
	data.Set("token", token)
	data.Set("client_id", c.Config.ClientID)
	if c.Config.ClientSecret != "" {
		data.Set("client_secret", c.Config.ClientSecret)
	}
	resp, err := c.Transport.Post(c.Endpoint("/oauth/revoke"), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	}, data.Encode())
	if err != nil {
		return err
	}
	_, err = CheckResponse(resp)
	return err
}

// Userinfo returns claims for an access token.
func (c *Client) Userinfo(accessToken string) (UserInfo, error) {
	resp, err := c.Transport.Get(c.Endpoint("/userinfo"), map[string]string{
		"Authorization": "Bearer " + accessToken,
		"Accept":        "application/json",
	})
	if err != nil {
		return UserInfo{}, err
	}
	body, err := CheckResponse(resp)
	if err != nil {
		return UserInfo{}, err
	}
	var info UserInfo
	if err := json.Unmarshal([]byte(body), &info); err != nil {
		return UserInfo{}, err
	}
	return info, nil
}

// FetchJWKS downloads the authority public keys.
func (c *Client) FetchJWKS() (JWKS, error) {
	resp, err := c.Transport.Get(c.Endpoint("/oauth/jwks.json"), map[string]string{"Accept": "application/json"})
	if err != nil {
		return JWKS{}, err
	}
	body, err := CheckResponse(resp)
	if err != nil {
		return JWKS{}, err
	}
	return ParseJWKS(body)
}

// VerifyToken verifies a token against the authority JWKS and validates its
// claims. When opts.Issuer is empty, the node id from discovery is used.
func (c *Client) VerifyToken(token string, opts VerifyOptions) (Claims, error) {
	if opts.Issuer == "" {
		metadata, err := c.Discovery()
		if err != nil {
			return Claims{}, err
		}
		opts.Issuer = metadata.NodeID
	}
	jwks, err := c.FetchJWKS()
	if err != nil {
		return Claims{}, err
	}
	return VerifyJWT(token, jwks, opts)
}

// AuthorizationBearer extracts a bearer token from an Authorization header.
func AuthorizationBearer(header string) (string, bool) {
	value := strings.TrimSpace(header)
	if len(value) < 8 || !strings.HasPrefix(strings.ToLower(value[:7]), "bearer ") {
		return "", false
	}
	token := strings.TrimSpace(value[7:])
	return token, token != ""
}
