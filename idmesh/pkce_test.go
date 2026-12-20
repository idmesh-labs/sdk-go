package idmesh_test

import (
	"testing"

	"github.com/idmesh/idmesh-go/idmesh"
)

func TestChallengeRFC7636Vector(t *testing.T) {
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	want := "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	if got := idmesh.ChallengeFor(verifier); got != want {
		t.Fatalf("ChallengeFor() = %q, want %q", got, want)
	}
}

func TestNewPkce(t *testing.T) {
	a, err := idmesh.NewPkce()
	if err != nil {
		t.Fatal(err)
	}
	b, err := idmesh.NewPkce()
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Verifier) != 43 {
		t.Fatalf("verifier length = %d, want 43", len(a.Verifier))
	}
	if a.Challenge != idmesh.ChallengeFor(a.Verifier) {
		t.Fatal("challenge does not match verifier")
	}
	if a.Verifier == b.Verifier {
		t.Fatal("two verifiers are equal")
	}
}
