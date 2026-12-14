package contracts_test

import (
	"strings"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/contracts"
)

const hostContext = `{"revision":1,"sensitivity":"high","confidentialityYears":10,"exposure":"internet","criticality":"moderate"}`

func TestDecodeHostContext(t *testing.T) {
	v, err := contracts.DecodeHostContext([]byte(hostContext))
	if err != nil || v.Revision != 1 || v.Sensitivity != "high" || v.ConfidentialityYears == nil || *v.ConfidentialityYears != 10 ||
		v.Exposure != "internet" || v.Criticality != "moderate" {
		t.Fatalf("%+v, %v", v, err)
	}
	unknown := `{"revision":100000000,"sensitivity":"unknown","confidentialityYears":null,"exposure":"unknown","criticality":"unknown"}`
	if v, err := contracts.DecodeHostContext([]byte(unknown)); err != nil || v.ConfidentialityYears != nil {
		t.Fatalf("every fact unknown: %+v, %v", v, err)
	}
	for _, edge := range []string{`"confidentialityYears":0`, `"confidentialityYears":200`} {
		if _, err := contracts.DecodeHostContext([]byte(strings.Replace(hostContext, `"confidentialityYears":10`, edge, 1))); err != nil {
			t.Errorf("%s: %v", edge, err)
		}
	}
	for name, body := range map[string]string{
		"revision 0":        strings.Replace(hostContext, `"revision":1`, `"revision":0`, 1),
		"revision too big":  strings.Replace(hostContext, `"revision":1`, `"revision":100000001`, 1),
		"fractional":        strings.Replace(hostContext, `"revision":1`, `"revision":1.5`, 1),
		"years too many":    strings.Replace(hostContext, `"confidentialityYears":10`, `"confidentialityYears":201`, 1),
		"negative years":    strings.Replace(hostContext, `"confidentialityYears":10`, `"confidentialityYears":-1`, 1),
		"years as text":     strings.Replace(hostContext, `"confidentialityYears":10`, `"confidentialityYears":"10"`, 1),
		"years missing":     strings.Replace(hostContext, `"confidentialityYears":10,`, ``, 1),
		"sensitivity":       strings.Replace(hostContext, `"high"`, `"secret"`, 1),
		"empty sensitivity": strings.Replace(hostContext, `"high"`, `""`, 1),
		"exposure":          strings.Replace(hostContext, `"internet"`, `"public"`, 1),
		"criticality":       strings.Replace(hostContext, `"moderate"`, `"urgent"`, 1),
		"case":              strings.Replace(hostContext, `"internet"`, `"Internet"`, 1),
		"extra key":         strings.Replace(hostContext, `{`, `{"note":"x",`, 1),
		"duplicate key":     strings.Replace(hostContext, `{`, `{"revision":2,`, 1),
		"not an object":     `[]`,
	} {
		if _, err := contracts.DecodeHostContext([]byte(body)); err == nil {
			t.Errorf("%s: accepted %s", name, body)
		}
	}
}
