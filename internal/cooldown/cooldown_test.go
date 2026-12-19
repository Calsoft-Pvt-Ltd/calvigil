package cooldown

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Calsoft-Pvt-Ltd/calvigil/internal/models"
	"go.uber.org/goleak"
)

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func response(body string) *http.Response {
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}
}

var now = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

func TestPublicationBoundaries(t *testing.T) {
	var count atomic.Int32
	client := &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
		count.Add(1)
		switch r.URL.String() {
		case "https://registry.npmjs.org/@team%2Flib":
			return response(`{"time":{"1.2.3":"2026-12-15T12:00:00Z","1.2.4":"2026-12-17T10:00:00Z"}}`), nil
		case "https://pypi.org/pypi/my-lib/1.0rc1/json":
			return response(`{"urls":[{"upload_time_iso_8601":"2026-12-15T12:00:01Z"},{"upload_time_iso_8601":"2026-12-10T00:00:00Z"}]}`), nil
		default:
			t.Errorf("unexpected URL %s", r.URL)
			return nil, fmt.Errorf("invalid URL")
		}
	})}
	npm := models.Package{Name: "@team/lib", Version: "1.2.3", Ecosystem: models.EcosystemNpm, PURL: "a"}
	py := models.Package{Name: "My_Lib", Version: "1.0rc1", Ecosystem: models.EcosystemPyPI, PURL: "b"}
	r, err := evaluate(t.Context(), client, []models.Package{npm, npm, py}, models.CooldownOptions{Minimum: 72 * time.Hour}, false, false, now)
	if err != nil || count.Load() != 2 || !r.Pass || r.Decision != "warn" || r.TooNew != 1 || r.Unknown != 0 || r.Checks[0].Status != "eligible" || !r.Checks[1].EligibleAt.Equal(now.Add(time.Second)) {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestRegistryGaps(t *testing.T) {
	for _, body := range []string{`{}`, `{"time":{"1.0.0":"2027-01-01T00:00:00Z"}}`, `{"time":{"1.0.0":"bad"}}`, "invalid"} {
		client := &http.Client{Transport: transport(func(*http.Request) (*http.Response, error) { return response(body), nil })}
		r, err := evaluate(t.Context(), client, []models.Package{{Name: "lib", Version: "1.0.0", Ecosystem: models.EcosystemNpm}}, models.CooldownOptions{Minimum: time.Hour, Policy: "block"}, false, false, now)
		if err != nil || r.Pass || r.Unknown != 1 || r.Decision != "block_release" {
			t.Fatalf("%+v %v", r, err)
		}
	}
}
func TestUntrustedPackagesAndEmptyInventory(t *testing.T) {
	client := &http.Client{Transport: transport(func(*http.Request) (*http.Response, error) {
		t.Error("unexpected public registry request")
		return nil, fmt.Errorf("unexpected")
	})}
	pkgs := []models.Package{
		{Ecosystem: models.EcosystemNpm, Name: "../bad", Version: "1.0.0"},
		{Ecosystem: models.EcosystemNpm, Name: "private", Version: "1.0.0", RegistryUnavailable: true},
		{Ecosystem: models.EcosystemPyPI, Name: "pkg", Version: ">=1"},
		{Ecosystem: models.EcosystemGo, Name: "skip", Version: "1.0.0"},
	}
	o := models.CooldownOptions{Minimum: time.Hour, Policy: "require-approval"}
	r, err := evaluate(t.Context(), client, pkgs, o, false, false, now)
	if err != nil || r.Pass || r.Unknown != 3 || r.Decision != "require_approval" {
		t.Fatalf("%+v %v", r, err)
	}
	r, err = Evaluate(t.Context(), nil, o, true, false, now)
	if err != nil || r.Pass || r.CoverageGap == "" {
		t.Fatal(r, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Evaluate(ctx, pkgs, o, true, false, now); err == nil {
		t.Fatal("cancellation ignored")
	}
}

func TestExactExceptions(t *testing.T) {
	file := filepath.Join(t.TempDir(), "approvals.json")
	pkgs := []models.Package{{Ecosystem: models.EcosystemPyPI, Name: "my_lib", Version: "1.0"}}
	o := models.CooldownOptions{Minimum: time.Hour, Exceptions: file, Policy: "require-approval"}
	for _, tc := range []struct {
		expiry, version string
		pass            bool
	}{
		{"2026-12-18T12:00:01Z", "1.0", true},
		{"2026-12-18T12:00:00Z", "1.0", false},
		{"2026-12-17T18:00:00Z", "1.0", false},
		{"2026-12-19T12:00:00Z", "1.1", false},
	} {
		entry := fmt.Sprintf(`[{"ecosystem":"PyPI","name":"my-lib","version":"%s","owner":"maintainer","justification":"approved emergency update","expires_at":"%s"}]`, tc.version, tc.expiry)
		if err := os.WriteFile(file, []byte(entry), 0600); err != nil {
			t.Fatal(err)
		}
		r, err := Evaluate(t.Context(), pkgs, o, true, false, now)
		if err != nil || r.Pass != tc.pass || (r.Excepted == 1) != tc.pass || r.Unknown != 1 {
			t.Fatalf("%+v %v", r, err)
		}
	}
	for _, raw := range []string{"null", "[{}]", `[{"owner":"test","other":"oops"}]`, `[]{}`, `[{"ecosystem":"PyPI","name":"my-lib","version":"1.0","owner":"a","expires_at":"2026-12-25T12:00:00Z"}]`} {
		if err := os.WriteFile(file, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := exceptions(file); err == nil {
			t.Errorf("allowed %s", raw)
		}
	}
	for _, o := range []models.CooldownOptions{{Policy: "block"}, {Minimum: -1}, {Minimum: time.Hour, Policy: "ignored"}} {
		if Validate(o) == nil {
			t.Error("bad option", o)
		}
	}
}

func TestLookupWorkersExitWhenCancelled(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	var started, finished atomic.Int32
	client := &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
		if started.Add(1) == 6 {
			cancel()
		}
		<-r.Context().Done()
		finished.Add(1)
		return nil, r.Context().Err()
	})}
	var packages []models.Package
	for i := range 24 {
		packages = append(packages, models.Package{Ecosystem: models.EcosystemNpm, Name: fmt.Sprintf("fixture%d", i), Version: "1.0.0"})
	}
	_, err := evaluate(ctx, client, packages, models.CooldownOptions{Minimum: time.Hour}, false, false, now)
	if err == nil || started.Load() != 6 || finished.Load() != 6 {
		t.Fatalf("workers %d started, %d stopped: %v", started.Load(), finished.Load(), err)
	}
}
