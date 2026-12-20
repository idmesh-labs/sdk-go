package idmesh

import "strings"

// Config holds the settings a host system needs to talk to its authority.
type Config struct {
	AuthorityURL     string
	ClientID         string
	ClientSecret     string
	RedirectURI      string
	Scopes           []string
	TimeoutSeconds   int
	ClockSkewSeconds int
}

// ResolvedConfig is Config with defaults applied and the URL normalized.
type ResolvedConfig struct {
	AuthorityURL     string
	ClientID         string
	ClientSecret     string
	RedirectURI      string
	Scopes           []string
	TimeoutSeconds   int
	ClockSkewSeconds int
}

// ResolveConfig applies defaults without validating.
func ResolveConfig(c Config) ResolvedConfig {
	scopes := c.Scopes
	if len(scopes) == 0 {
		scopes = []string{"openid", "profile"}
	}
	timeout := c.TimeoutSeconds
	if timeout == 0 {
		timeout = 15
	}
	skew := c.ClockSkewSeconds
	if skew == 0 {
		skew = 300
	}
	return ResolvedConfig{
		AuthorityURL:     strings.TrimRight(c.AuthorityURL, "/"),
		ClientID:         c.ClientID,
		ClientSecret:     c.ClientSecret,
		RedirectURI:      c.RedirectURI,
		Scopes:           scopes,
		TimeoutSeconds:   timeout,
		ClockSkewSeconds: skew,
	}
}

// Validate checks the mandatory fields.
func (c ResolvedConfig) Validate() error {
	if c.AuthorityURL == "" {
		return errString("idmesh: authorityUrl is required")
	}
	if !strings.HasPrefix(c.AuthorityURL, "http://") && !strings.HasPrefix(c.AuthorityURL, "https://") {
		return errString("idmesh: authorityUrl must start with http:// or https://")
	}
	if c.ClientID == "" {
		return errString("idmesh: clientId is required")
	}
	if c.RedirectURI == "" {
		return errString("idmesh: redirectUri is required")
	}
	if c.TimeoutSeconds <= 0 {
		return errString("idmesh: timeout must be positive")
	}
	if c.ClockSkewSeconds < 0 {
		return errString("idmesh: clock skew cannot be negative")
	}
	return nil
}
