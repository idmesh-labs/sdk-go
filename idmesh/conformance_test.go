package idmesh_test

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/idmesh/idmesh-go/idmesh"
)

type conformanceVector struct {
	Name   string `json:"name"`
	Token  string `json:"token"`
	Expect struct {
		Valid bool   `json:"valid"`
		Error string `json:"error"`
	} `json:"expect"`
}

type conformanceCorpus struct {
	Issuer   string              `json:"issuer"`
	Audience string              `json:"audience"`
	Now      int64               `json:"now"`
	Jwks     idmesh.JWKS         `json:"jwks"`
	Vectors  []conformanceVector `json:"vectors"`
}

func TestConformanceVectors(t *testing.T) {
	raw, err := os.ReadFile("../tests/vectors/token-validation.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus conformanceCorpus
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	for _, vector := range corpus.Vectors {
		t.Run(vector.Name, func(t *testing.T) {
			_, err := idmesh.VerifyJWT(vector.Token, corpus.Jwks, idmesh.VerifyOptions{
				Issuer:   corpus.Issuer,
				Audience: corpus.Audience,
				Now:      corpus.Now,
			})
			if vector.Expect.Valid {
				if err != nil {
					t.Fatalf("expected a valid token, got %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("expected an error")
			}
			if !strings.Contains(err.Error(), vector.Expect.Error) {
				t.Fatalf("error %q does not contain %q", err, vector.Expect.Error)
			}
		})
	}
}
