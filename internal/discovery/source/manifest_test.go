package source

import (
	"context"
	"reflect"
	"testing"
)

func TestManifestFindingsExcludeCommentsURLsAndVersions(t *testing.T) {
	requirements := []byte("# cryptography\ncryptography==42.0.0\n- r elsewhere\nPyNaCl @ https://synthetic-forbidden.invalid/pkg\nPyCryptodome>=3.12\n")
	goMod := []byte("module example.invalid\nrequire (\n golang.org/x/crypto v0.48.0 // indirect\n)\nreplace golang.org/x/crypto => ../synthetic-forbidden\n")
	for _, tc := range []struct {
		name string
		data []byte
		want []Evidence
	}{
		{"requirements.txt", requirements, []Evidence{{Kind: "manifest", Library: "cryptography", Line: 2}, {Kind: "manifest", Library: "pycryptodome", Line: 5}}},
		{"go.mod", goMod, []Evidence{{Kind: "manifest", Library: "golang.org/x/crypto", Line: 3}}},
	} {
		if got := InspectManifest(tc.name, tc.data); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: got %+v, expected %+v", tc.name, got, tc.want)
		}
	}
}

func TestMavenManifestReportsOnlyDirectLiteralDependencies(t *testing.T) {
	source := []byte(`<project xmlns="http://maven.apache.org/POM/4.0.0">
 <dependencies>
  <dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>synthetic-secret</version><scope>test</scope></dependency>
  <dependency><groupId>org.bouncycastle</groupId><artifactId>${unknown}</artifactId></dependency>
 </dependencies>
 <dependencyManagement><dependencies><dependency><groupId>com.google.crypto.tink</groupId><artifactId>tink</artifactId></dependency></dependencies></dependencyManagement>
</project>`)
	facts, err := InspectMavenManifest(source)
	want := []Evidence{{Kind: "manifest", Library: "org.bouncycastle:bcprov-jdk18on", Line: 3, Test: true}}
	if err != nil || !reflect.DeepEqual(facts, want) {
		t.Fatalf("unexpected Maven results: %+v, %v", facts, err)
	}
	entity := []byte(`<!DOCTYPE project [<!ENTITY ext SYSTEM "file:///synthetic-secret">]><project>&ext;</project>`)
	if facts, err := InspectMavenManifest(entity); facts != nil || err != ErrMavenManifest {
		t.Fatalf("unexpected entity declaration result: %+v, %v", facts, err)
	}
}

func TestGradleLiteralDependencies(t *testing.T) {
	data := []byte(`plugins {
    id("synthetic-secret")
}
dependencies {
    implementation("org.bouncycastle:bcprov-jdk18on:1.78")
    testImplementation 'com.google.crypto.tink:tink:1.1'
    implementation("org.bouncycastle:bcprov-jdk18on:$version")
    /*
    implementation("org.bouncycastle:bcprov-jdk18on:1.78")
    */
}
`)
	want := []Evidence{
		{Kind: "manifest", Library: "org.bouncycastle:bcprov-jdk18on", Line: 5},
		{Kind: "manifest", Library: "com.google.crypto.tink:tink", Line: 6, Test: true},
	}
	if got, err := InspectGradleManifest(data); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected Gradle manifest: %+v", got)
	}
}

func TestPyProjectLiteralDependencies(t *testing.T) {
	data := []byte(`[project]
name = "sample"
dependencies = [
  "cryptography>=42",
  "PyNaCl @ https://synthetic-secret.invalid",
  "pycryptodome==3.0",
]
[project.optional-dependencies]
test = ["cryptography"]
`)
	facts, err := InspectPyProject(context.Background(), data)
	want := []Evidence{
		{Kind: "manifest", Library: "cryptography", Line: 3},
		{Kind: "manifest", Library: "pycryptodome", Line: 3},
	}
	if err != nil || !reflect.DeepEqual(facts, want) {
		t.Fatalf("unexpected pyproject manifest: %+v, %v", facts, err)
	}
}
