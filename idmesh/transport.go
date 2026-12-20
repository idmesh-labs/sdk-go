package idmesh

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Response is the transport-neutral HTTP response.
type Response struct {
	Status int
	Body   string
}

// Transport is the HTTP seam. The default implementation uses net/http;
// tests inject a mock.
type Transport interface {
	Get(url string, headers map[string]string) (*Response, error)
	Post(url string, headers map[string]string, body string) (*Response, error)
}

// HTTPTransport talks to the network with net/http.
type HTTPTransport struct {
	Timeout time.Duration
}

// NewHTTPTransport returns a transport with a timeout.
func NewHTTPTransport(timeout time.Duration) HTTPTransport {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	return HTTPTransport{Timeout: timeout}
}

// Get performs a GET request.
func (t HTTPTransport) Get(url string, headers map[string]string) (*Response, error) {
	return t.do(http.MethodGet, url, headers, "")
}

// Post performs a POST request.
func (t HTTPTransport) Post(url string, headers map[string]string, body string) (*Response, error) {
	return t.do(http.MethodPost, url, headers, body)
}

func (t HTTPTransport) do(method, url string, headers map[string]string, body string) (*Response, error) {
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	client := &http.Client{Timeout: t.Timeout}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	return &Response{Status: resp.StatusCode, Body: string(data)}, nil
}

// EncodeQuery builds a URL query in sorted key order.
func EncodeQuery(params map[string]string) string {
	keys := make([]string, 0, len(params))
	for key := range params {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, url.QueryEscape(key)+"="+url.QueryEscape(params[key]))
	}
	return strings.Join(parts, "&")
}

// CheckResponse returns a 2xx body or an ApiError carrying OAuth details.
func CheckResponse(r *Response) (string, error) {
	if r.Status >= 200 && r.Status < 300 {
		return r.Body, nil
	}
	var payload struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	description := ""
	if err := json.Unmarshal([]byte(r.Body), &payload); err != nil {
		description = r.Body
	} else {
		description = payload.Description
	}
	return "", &ApiError{Status: r.Status, Code: payload.Error, Description: description}
}
