package source

import (
	"reflect"
	"testing"
)

func TestSourceConfigLineProvenance(t *testing.T) {
	input := []byte("# ssl_protocols TLSv1;\ninclude synthetic-secret;\nssl_protocols TLSv1.2 TLSv1.3;\n")
	got, partial, err := InspectSourceConfiguration("nginx", input)
	want := []Evidence{
		{Kind: "config", Library: "nginx", Setting: "ssl_protocols", Value: "TLSv1.2", Line: 3},
		{Kind: "config", Library: "nginx", Setting: "ssl_protocols", Value: "TLSv1.3", Line: 3},
	}
	if err != nil || !partial || !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected source configuration result: %+v, %t, %v", got, partial, err)
	}
}
