package contracts

import (
	"fmt"
	"strings"
	"testing"
)

const validPlan = `{"planId":"11111111-1111-8111-8111-111111111111","assetId":"22222222-2222-4222-8222-222222222222","scopeId":"33333333-3333-4333-8333-333333333333","revision":1,"mode":"full","selectorHandles":["root"],"detectors":["x509-certificate"],"notBefore":"2026-12-08T00:00:00Z"}`

func TestDecodePlans(t *testing.T) {
	plans, err := DecodePlans([]byte(`[` + validPlan + `]`))
	if err != nil || len(plans) != 1 || plans[0].SelectorHandles[0] != "root" {
		t.Fatalf("valid: %+v %v", plans, err)
	}
	if plans, err := DecodePlans([]byte(`[]`)); err != nil || plans == nil || len(plans) != 0 {
		t.Fatalf("empty: %v %v", plans, err)
	}
	distinct := make([]string, MaxPlans+1)
	for i := range distinct {
		distinct[i] = strings.Replace(validPlan, "11111111-1111-8111-8111-111111111111", fmt.Sprintf("11111111-1111-8111-8111-%012d", i), 1)
	}
	if plans, err := DecodePlans([]byte(`[` + strings.Join(distinct[:MaxPlans], ",") + `]`)); err != nil || len(plans) != MaxPlans {
		t.Fatalf("a full page: %d %v", len(plans), err)
	}
	many := strings.Join(distinct, ",")
	for name, body := range map[string]string{
		"object":         validPlan,
		"null":           `null`,
		"too many":       `[` + many + `]`,
		"duplicate id":   `[` + validPlan + `,` + validPlan + `]`,
		"unknown field":  `[` + strings.Replace(validPlan, `"mode"`, `"path":"/etc","mode"`, 1) + `]`,
		"missing field":  `[` + strings.Replace(validPlan, `"mode":"full",`, ``, 1) + `]`,
		"duplicate key":  `[` + strings.Replace(validPlan, `"mode":"full"`, `"mode":"full","mode":"full"`, 1) + `]`,
		"bad mode":       `[` + strings.Replace(validPlan, `"full"`, `"deep"`, 1) + `]`,
		"no selectors":   `[` + strings.Replace(validPlan, `["root"]`, `[]`, 1) + `]`,
		"null selectors": `[` + strings.Replace(validPlan, `["root"]`, `null`, 1) + `]`,
		"path selector":  `[` + strings.Replace(validPlan, `["root"]`, `["/etc"]`, 1) + `]`,
		"no detectors":   `[` + strings.Replace(validPlan, `["x509-certificate"]`, `[]`, 1) + `]`,
		"bad uuid":       `[` + strings.Replace(validPlan, `22222222-2222`, `ZZZZZZZZ-2222`, 1) + `]`,
		"negative rev":   `[` + strings.Replace(validPlan, `"revision":1`, `"revision":-1`, 1) + `]`,
		"bad time":       `[` + strings.Replace(validPlan, `2026-12-08T00:00:00Z`, `tomorrow`, 1) + `]`,
		"trailing data":  `[` + validPlan + `] x`,
	} {
		if _, err := DecodePlans([]byte(body)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
