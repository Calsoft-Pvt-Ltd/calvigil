package matcher

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Calsoft-Pvt-Ltd/calvigil/internal/models"
)

func TestPriorityAcrossScanTypes(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sites/default/files/feeds/known_exploited_vulnerabilities.json":
			fmt.Fprint(w, `{"dateReleased":"2026-12-17T12:00:00Z","vulnerabilities":[{"cveID":"CVE-2026-1001"}]}`)
		case "/data/v1/epss":
			if strings.Count(r.URL.Query().Get("cve"), "CVE-2026-1002") != 1 {
				t.Error(r.URL)
			}
			fmt.Fprint(w, `{"data":[{"cve":"CVE-2026-1002","epss":"0.70000","date":"2026-12-18"},{"cve":"CVE-2026-1003","epss":"0.95","date":"2026-11-01"},{"cve":"CVE-2026-1004","epss":"NaN","date":"2026-12-18"}]}`)
		default:
			t.Error(r.URL)
		}
	}))
	defer ts.Close()
	client := &http.Client{Transport: &redirectTransport{server: ts}}
	o := models.PriorityOptions{Enabled: true, Environment: "production", FailOn: "critical"}
	for _, path := range []string{"source", "binary", "image:example"} {
		result := &models.ScanResult{ProjectPath: path, Vulnerabilities: []models.Vulnerability{
			{ID: "CVE-2026-1003", Severity: models.SeverityLow},
			{ID: "fixture", Severity: models.SeverityMedium, Aliases: []string{"cve-2026-1002", "CVE-2026-1002"}, Score: 4.9, Package: models.Package{Name: "library"}, Reachable: "imported — test", FixedIn: "2.0"},
			{ID: "CVE-2026-1004", Severity: models.SeverityUnknown},
			{ID: "vendor", Severity: models.SeverityLow, Aliases: []string{"CVE-2026-1001"}},
		}}
		if err := prioritize(t.Context(), client, result, o, false, now); err != nil {
			t.Fatal(err)
		}
		v := result.Vulnerabilities
		if result.PolicyError() == nil || result.Prioritization.Highest != "critical" || v[0].Priority != "critical" || !v[0].KnownExploited || v[0].Severity != models.SeverityLow || v[0].Risk.KEVStatus != "current" {
			t.Fatalf("%s KEV %+v", path, v[0])
		}
		if v[1].Priority != "high" || v[1].EPSSScore == nil || *v[1].EPSSScore != .7 || v[1].Risk.Score != 69 || v[1].Score != 4.9 || !strings.Contains(v[1].Risk.Action, "2.0") {
			t.Fatalf("%s EPSS %+v", path, v[1])
		}
		if v[2].Priority != "medium" || v[2].Risk.EPSSStatus != "missing" || v[3].Priority != "low" || v[3].Risk.EPSSStatus != "stale" || v[3].EPSSScore != nil {
			t.Fatalf("%s stale %+v", path, v)
		}
	}
}

func TestPriorityUnavailable(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "unavailable", 503) }))
	defer ts.Close()
	client := &http.Client{Transport: &redirectTransport{server: ts}}
	for _, offline := range []bool{true, false} {
		result := &models.ScanResult{Vulnerabilities: []models.Vulnerability{
			{ID: "AI-001", Severity: models.SeverityLow},
			{ID: "CVE-2025-5555", Severity: models.SeverityHigh, Package: models.Package{Indirect: true}},
		}}
		o := models.PriorityOptions{Enabled: true, FailOn: "critical"}
		if err := prioritize(t.Context(), client, result, o, offline, time.Now()); err != nil {
			t.Fatal(err)
		}
		v := result.Vulnerabilities
		state := "missing"
		if offline {
			state = "offline"
		}
		if result.PolicyError() != nil || v[0].Priority != "high" || v[0].Risk.KEVStatus != state || v[0].Risk.EPSSStatus != state || v[1].Risk.KEVStatus != "no_cve" || (len(result.Errors) > 0) == offline {
			t.Errorf("%+v", result)
		}
	}
	for _, o := range []models.PriorityOptions{{FailOn: "critical"}, {Enabled: true, Environment: "typo"}, {Enabled: true, FailOn: "typo"}} {
		if ValidatePriority(o) == nil {
			t.Fatal("accepted invalid priority", o)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := Prioritize(ctx, new(models.ScanResult), models.PriorityOptions{Enabled: true}, true); err == nil {
		t.Fatal("ignored cancellation")
	}
}

func TestPriorityContextOrdering(t *testing.T) {
	r := &models.ScanResult{Vulnerabilities: []models.Vulnerability{
		{ID: "indirect", Severity: models.SeverityMedium, Package: models.Package{Indirect: true}},
		{ID: "direct", Severity: models.SeverityMedium, Package: models.Package{Name: "lib"}, Reachable: "imported", FixedIn: "2.0"},
	}}
	if err := Prioritize(t.Context(), r, models.PriorityOptions{Enabled: true, Environment: "staging"}, true); err != nil {
		t.Fatal(err)
	}
	if r.Vulnerabilities[0].ID != "direct" || r.Vulnerabilities[0].Risk.Score <= r.Vulnerabilities[1].Risk.Score {
		t.Fatal(r.Vulnerabilities)
	}
}
