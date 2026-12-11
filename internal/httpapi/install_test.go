package httpapi_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Rockstarravo/quantumradar/internal/httpapi"
	"github.com/Rockstarravo/quantumradar/internal/inventory"
	"github.com/Rockstarravo/quantumradar/internal/oidc"
)

// auditingService records denials, which a refused read writes.
type auditingService struct {
	fakeOperatorService
	denied []string
}

func (a *auditingService) RecordAudit(_ context.Context, _ inventory.Principal, action, _, outcome string) error {
	a.denied = append(a.denied, action+"/"+outcome)
	return nil
}

func TestInstallSettingsFillTheConsoleCommand(t *testing.T) {
	v := fakeVerifier{
		"operator": {Subject: "op-1", Role: oidc.RoleOperator},
		"viewer":   {Subject: "viewer-1", Role: oidc.RoleViewer},
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	want := httpapi.InstallSettings{Server: "qr.example", CA: "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n", Release: "v1.2.3"}
	flow := &fakeFlow{verifiers: map[string]string{}, codes: map[string]struct{ token, v string }{}}
	svc := &auditingService{}
	withSettings := httptest.NewServer(httpapi.OperatorHandler(svc, v, logger, httpapi.DefaultLimits(nil),
		&httpapi.BrowserLogin{Flow: flow, Origin: uiOrigin, Install: want}))
	t.Cleanup(withSettings.Close)
	without := httptest.NewServer(httpapi.OperatorHandler(&fakeOperatorService{}, v, logger, httpapi.DefaultLimits(nil), nil))
	t.Cleanup(without.Close)

	read := func(srv *httptest.Server, token, path string) (int, map[string]any) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, out
	}
	if code, got := read(withSettings, "operator", "/v1/install"); code != http.StatusOK || len(got) != 3 ||
		got["server"] != want.Server || got["ca"] != want.CA || got["release"] != want.Release {
		t.Fatalf("settings: %d %v", code, got)
	}
	if code, got := read(without, "operator", "/v1/install"); code != http.StatusOK || got["server"] != "" || got["ca"] != "" || got["release"] != "" {
		t.Fatalf("no settings: %d %v", code, got)
	}
	if code, got := read(withSettings, "viewer", "/v1/install"); code != http.StatusForbidden || got["code"] != "forbidden" {
		t.Fatalf("viewer: %d %v", code, got)
	}
	if len(svc.denied) != 1 || svc.denied[0] != "install.read/denied" {
		t.Fatalf("audit: %v", svc.denied)
	}
	if code, got := read(withSettings, "operator", "/v1/install?x=1"); code != http.StatusBadRequest || got["code"] != "invalid_query" {
		t.Fatalf("query: %d %v", code, got)
	}
}
