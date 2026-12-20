package idmesh

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// FederationConfig authenticates a host system against a peer authority.
type FederationConfig struct {
	AuthorityURL   string
	NodeID         string
	PeerToken      string
	TimeoutSeconds int
}

// Event is one signed entry of an authority's hash-chained log.
type Event struct {
	Seq     int64       `json:"seq"`
	Prev    string      `json:"prev"`
	Type    string      `json:"type"`
	Issuer  string      `json:"issuer"`
	Iat     string      `json:"iat"`
	Payload interface{} `json:"payload"`
	Sig     string      `json:"sig"`
}

// EventPage is one page of pulled events.
type EventPage struct {
	Events  []Event `json:"events"`
	Next    int64   `json:"next"`
	HasMore bool    `json:"has_more"`
}

// Link is a mutually signed account association.
type Link struct {
	A      string `json:"a"`
	B      string `json:"b"`
	Iat    string `json:"iat"`
	SigA   string `json:"sig_a"`
	SigB   string `json:"sig_b"`
	Status string `json:"status"`
}

// NodeKeys is the key set a peer publishes.
type NodeKeys struct {
	NodeID     string `json:"node_id"`
	Signing    []JWK  `json:"signing"`
	Encryption []JWK  `json:"encryption"`
}

// FederationClient talks to peer authorities with a peer token.
type FederationClient struct {
	BaseURL   string
	Headers   map[string]string
	Transport Transport
}

// NewFederationClient builds a federation client with the net/http transport.
func NewFederationClient(c FederationConfig) *FederationClient {
	timeout := c.TimeoutSeconds
	if timeout <= 0 {
		timeout = 15
	}
	return &FederationClient{
		BaseURL: strings.TrimRight(c.AuthorityURL, "/"),
		Headers: map[string]string{
			"Authorization": "Bearer " + c.PeerToken,
			"Accept":        "application/json",
			"X-IdMesh-Node": c.NodeID,
		},
		Transport: NewHTTPTransport(time.Duration(timeout) * time.Second),
	}
}

// NewFederationClientWithTransport builds a federation client with a custom
// transport (tests).
func NewFederationClientWithTransport(c FederationConfig, transport Transport) *FederationClient {
	client := NewFederationClient(c)
	client.Transport = transport
	return client
}

func (f *FederationClient) endpoint(path string) string {
	return f.BaseURL + path
}

func itoa(v int) string {
	return strconv.Itoa(v)
}

func itoa64(v int64) string {
	return strconv.FormatInt(v, 10)
}

// PullEvents fetches one page of the peer's event log.
func (f *FederationClient) PullEvents(since int64, limit int) (EventPage, error) {
	query := EncodeQuery(map[string]string{
		"since": itoa64(since),
		"limit": itoa(limit),
	})
	resp, err := f.Transport.Get(f.endpoint("/federation/v1/events")+"?"+query, f.Headers)
	if err != nil {
		return EventPage{}, err
	}
	body, err := CheckResponse(resp)
	if err != nil {
		return EventPage{}, err
	}
	var page EventPage
	if err := json.Unmarshal([]byte(body), &page); err != nil {
		return EventPage{}, err
	}
	return page, nil
}

// PullRevocations fetches the signed revocation bundle (raw JSON).
func (f *FederationClient) PullRevocations() (string, error) {
	resp, err := f.Transport.Get(f.endpoint("/federation/v1/revocations"), f.Headers)
	if err != nil {
		return "", err
	}
	return CheckResponse(resp)
}

// FetchKeys fetches the peer's current signing and encryption keys.
func (f *FederationClient) FetchKeys() (NodeKeys, error) {
	resp, err := f.Transport.Get(f.endpoint("/federation/v1/keys"), f.Headers)
	if err != nil {
		return NodeKeys{}, err
	}
	body, err := CheckResponse(resp)
	if err != nil {
		return NodeKeys{}, err
	}
	var keys NodeKeys
	if err := json.Unmarshal([]byte(body), &keys); err != nil {
		return NodeKeys{}, err
	}
	return keys, nil
}

// ListLinks returns the account links involving an FQID.
func (f *FederationClient) ListLinks(fqid string) ([]Link, error) {
	query := EncodeQuery(map[string]string{"fqid": fqid})
	resp, err := f.Transport.Get(f.endpoint("/federation/v1/links")+"?"+query, f.Headers)
	if err != nil {
		return nil, err
	}
	body, err := CheckResponse(resp)
	if err != nil {
		return nil, err
	}
	var links []Link
	if err := json.Unmarshal([]byte(body), &links); err != nil {
		return nil, err
	}
	return links, nil
}
