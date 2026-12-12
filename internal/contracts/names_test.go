package contracts_test

import (
	"strings"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/contracts"
)

func TestValidDisplayName(t *testing.T) {
	for _, ok := range []string{"web-01", "Web server 1", "Café (Paris) #2", "数据库 主", "a", strings.Repeat("x", contracts.MaxDisplayName), "ü" + strings.Repeat("y", contracts.MaxDisplayName-2)} {
		if !contracts.ValidDisplayName(ok) {
			t.Errorf("refused %q", ok)
		}
	}
	for _, bad := range []string{
		"", " lead", "trail ", "two  spaces", strings.Repeat("x", contracts.MaxDisplayName+1),
		"tab\there", "new\nline", "nul\x00", "bidi\u202eevil", "zero\u200bwidth", "joiner\u200d", "nbsp\u00a0space", "ideographic\u3000space",
		"bad\xffutf8", "del\x7f",
	} {
		if contracts.ValidDisplayName(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestDecodeAssetAcceptsSpacedNamesOnly(t *testing.T) {
	body := func(identity, name string) []byte {
		return []byte(`{"kind":"host","namespace":"prod","externalIdentity":"` + identity + `","displayHandle":"` + name + `"}`)
	}
	if v, err := contracts.DecodeAsset(body("web-01", "Web server 1")); err != nil || v.DisplayHandle != "Web server 1" {
		t.Fatalf("%+v %v", v, err)
	}
	if _, err := contracts.DecodeAsset(body("web 01", "Web server 1")); err == nil {
		t.Fatal("an identity with a space was accepted")
	}
	if _, err := contracts.DecodeAsset(body("web-01", "Web  server")); err == nil {
		t.Fatal("a name with two spaces was accepted")
	}
}
