package idmesh

import "fmt"

type errString string

func (e errString) Error() string { return string(e) }

// ApiError is returned for non-2xx answers of an authority.
type ApiError struct {
	Status      int
	Code        string
	Description string
}

// Error implements the error interface.
func (e *ApiError) Error() string {
	if e.Description != "" {
		return fmt.Sprintf("idmesh: %s: %s", e.Code, e.Description)
	}
	if e.Code != "" {
		return fmt.Sprintf("idmesh: %s (HTTP %d)", e.Code, e.Status)
	}
	return fmt.Sprintf("idmesh: HTTP %d", e.Status)
}
