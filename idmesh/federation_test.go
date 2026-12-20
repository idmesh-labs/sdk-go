package idmesh_test

import (
	"strings"
	"testing"

	"github.com/idmesh/idmesh-go/idmesh"
	testutil "github.com/idmesh/idmesh-go/idmesh/testing"
)

const peer = "http://peer.local"

func mockFederation(transport idmesh.Transport) *idmesh.FederationClient {
	return idmesh.NewFederationClientWithTransport(idmesh.FederationConfig{
		AuthorityURL: peer,
		NodeID:       "idm:s2.corp",
		PeerToken:    "peer-token",
	}, transport)
}

func TestPullEvents(t *testing.T) {
	query := idmesh.EncodeQuery(map[string]string{"since": "0", "limit": "2"})
	transport := testutil.MockTransport{Responses: map[string]idmesh.Response{
		"GET " + peer + "/federation/v1/events?" + query: {
			Status: 200,
			Body:   `{"events":[{"seq":1,"prev":"","type":"account.link","issuer":"idm:s1.corp","iat":"2026-01-01T00:00:00Z","payload":{"a":"alice@s1.corp"},"sig":"sig-1"}],"next":2,"has_more":false}`,
		},
	}}
	page, err := mockFederation(transport).PullEvents(0, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(page.Events))
	}
	if page.Events[0].Type != "account.link" || page.Events[0].Seq != 1 {
		t.Fatalf("unexpected event: %+v", page.Events[0])
	}
	if page.Next != 2 || page.HasMore {
		t.Fatalf("unexpected page: %+v", page)
	}
}

func TestPullEventsError(t *testing.T) {
	query := idmesh.EncodeQuery(map[string]string{"since": "0", "limit": "10"})
	transport := testutil.MockTransport{Responses: map[string]idmesh.Response{
		"GET " + peer + "/federation/v1/events?" + query: {
			Status: 401,
			Body:   `{"error":"unauthorized"}`,
		},
	}}
	_, err := mockFederation(transport).PullEvents(0, 10)
	if err == nil || !strings.Contains(err.Error(), "unauthorized") {
		t.Fatalf("expected an unauthorized error, got %v", err)
	}
}

func TestListLinks(t *testing.T) {
	query := idmesh.EncodeQuery(map[string]string{"fqid": "alice@s1.corp"})
	transport := testutil.MockTransport{Responses: map[string]idmesh.Response{
		"GET " + peer + "/federation/v1/links?" + query: {
			Status: 200,
			Body:   `[{"a":"alice@s1.corp","b":"alice@s2.corp","iat":"x","sig_a":"s1","sig_b":"s2","status":"active"}]`,
		},
	}}
	links, err := mockFederation(transport).ListLinks("alice@s1.corp")
	if err != nil {
		t.Fatal(err)
	}
	if len(links) != 1 || links[0].B != "alice@s2.corp" || links[0].Status != "active" {
		t.Fatalf("unexpected links: %+v", links)
	}
}

func TestFetchKeys(t *testing.T) {
	transport := testutil.MockTransport{Responses: map[string]idmesh.Response{
		"GET " + peer + "/federation/v1/keys": {
			Status: 200,
			Body:   `{"node_id":"idm:s1.corp","signing":[{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"AAAA"}],"encryption":[]}`,
		},
	}}
	keys, err := mockFederation(transport).FetchKeys()
	if err != nil {
		t.Fatal(err)
	}
	if keys.NodeID != "idm:s1.corp" || len(keys.Signing) != 1 || keys.Signing[0].Kid != "k1" || len(keys.Encryption) != 0 {
		t.Fatalf("unexpected keys: %+v", keys)
	}
}

func TestPullRevocations(t *testing.T) {
	transport := testutil.MockTransport{Responses: map[string]idmesh.Response{
		"GET " + peer + "/federation/v1/revocations": {
			Status: 200,
			Body:   `{"issued_at":"2026-01-01T00:00:00Z","entries":[],"sig":"x"}`,
		},
	}}
	bundle, err := mockFederation(transport).PullRevocations()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(bundle, "issued_at") {
		t.Fatalf("unexpected bundle: %q", bundle)
	}
}
