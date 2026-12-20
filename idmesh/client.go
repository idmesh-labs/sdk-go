// Package idmesh is the Go SDK for integrating a system with an idmesh
// authority.
//
// Phase 1 skeleton: configuration and URL helpers only. Token verification,
// middleware and federation helpers arrive in later phases.
package idmesh

import (
	"net/url"
	"strings"
)

// Version of the SDK.
const Version = "0.1.0"

// Config holds the settings a host system needs to talk to its authority.
type Config struct {
	AuthorityURL string
	ClientID     string
	ClientSecret string
	RedirectURI  string
	Scopes       []string
}

// Client is the entry point of the SDK.
type Client struct {
	Config Config
}

// NewClient builds a client from a configuration.
func NewClient(cfg Config) *Client {
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{"openid", "profile"}
	}
	return &Client{Config: cfg}
}

// DiscoveryURL returns the node metadata endpoint of the authority.
func (c *Client) DiscoveryURL() string {
	return trimSlash(c.Config.AuthorityURL) + "/.well-known/identity-node.json"
}

// AuthorizeURL returns the browser login URL for the given state.
// PKCE is added when the authorization flow lands.
func (c *Client) AuthorizeURL(state string) string {
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", c.Config.ClientID)
	q.Set("redirect_uri", c.Config.RedirectURI)
	q.Set("state", state)
	q.Set("scope", strings.Join(c.Config.Scopes, " "))
	return trimSlash(c.Config.AuthorityURL) + "/oauth/authorize?" + q.Encode()
}

func trimSlash(s string) string {
	return strings.TrimRight(s, "/")
}
