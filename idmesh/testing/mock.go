// Package testutil provides canned HTTP responses for SDK tests.
package testutil

import (
	"fmt"

	"github.com/idmesh/idmesh-go/idmesh"
)

// MockTransport implements idmesh.Transport without touching the network.
// Responses are keyed by "METHOD url".
type MockTransport struct {
	Responses map[string]idmesh.Response
}

// Get returns the canned GET response for the URL.
func (m MockTransport) Get(url string, headers map[string]string) (*idmesh.Response, error) {
	return m.lookup("GET", url)
}

// Post returns the canned POST response for the URL.
func (m MockTransport) Post(url string, headers map[string]string, body string) (*idmesh.Response, error) {
	return m.lookup("POST", url)
}

func (m MockTransport) lookup(method, url string) (*idmesh.Response, error) {
	response, ok := m.Responses[method+" "+url]
	if !ok {
		return nil, fmt.Errorf("mock: no response for %s %s", method, url)
	}
	return &response, nil
}
