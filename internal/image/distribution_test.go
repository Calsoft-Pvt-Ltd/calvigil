package image

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Calsoft-Pvt-Ltd/calvigil/internal/matcher"
	"github.com/Calsoft-Pvt-Ltd/calvigil/internal/models"
	"go.uber.org/goleak"
)

type fixtureVendor struct {
	ecosystem string
	packages  []models.Package
	err       error
}

func (f *fixtureVendor) MatchDistribution(_ context.Context, eco string, pkgs []models.Package) ([]models.Vulnerability, error) {
	f.ecosystem = eco
	f.packages = pkgs
	return []models.Vulnerability{{ID: "DSA-fixture", Package: pkgs[0], FixedIn: "1:2.4-3deb12u2"}}, f.err
}

func TestImageVendorSeparation(t *testing.T) {
	installFakeSyft(t, []byte(`{
 "artifacts":[
 {"name":"fixture-lib","version":"1:2.4-3deb12u1+b2","type":"deb","language":"python","metadata":{"source":"fixture","sourceVersion":"1:2.4-3deb12u1","architecture":"amd64"}},
 {"name":"fixture","version":"1.1.0","type":"npm","metadata":{"source":{"url":"fixture"}}}],
 "source":{"metadata":{"architecture":"arm64"}},"distro":{"id":"debian","versionID":"12.8"},"other":[1,2]}`), 0)
	generic := new(fakeImageMatcher)
	vendor := new(fixtureVendor)
	s := NewScanner("app:fixture", false, []matcher.Matcher{generic})
	s.EnableOSScan(vendor, true)
	got, err := s.Scan(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	info := got.ImageOS
	if vendor.ecosystem != "Debian:12" || len(vendor.packages) != 1 || len(generic.packages) != 1 || len(got.Vulnerabilities) != 2 || info.ApplicationPackages != 1 || info.OSPackages != 1 || info.CheckedPackages != 1 || info.Architecture != "arm64" || info.Coverage != "checked" || info.Recommendation == "" {
		t.Fatalf("unexpected scan %+v", info)
	}
	p := vendor.packages[0]
	if p.Kind != "os" || p.Origin != "fixture" || p.SourceVersion != "1:2.4-3deb12u1" || p.Version != "1:2.4-3deb12u1+b2" || p.Architecture != "amd64" || generic.packages[0].Kind != "application" {
		t.Fatalf("lost inventory %+v", got.Packages)
	}
	vendor.err = errors.New("missing detail")
	if _, err = s.Scan(t.Context()); !errors.Is(err, vendor.err) {
		t.Fatalf("hidden error %v", err)
	}
}

func TestImageCoverage(t *testing.T) {
	for _, tc := range []struct{ id, release, typ, eco, coverage string }{
		{"ubuntu", "22.04.5", "deb", "Ubuntu:22.04:LTS", "checked"},
		{"ubuntu", "26.10", "deb", "Ubuntu:26.10", "checked"},
		{"alpine", "3.22.4", "apk", "Alpine:v3.22", "checked"},
		{"alpine", "edge", "apk", "", "unsupported"},
		{"debian", "99", "deb", "", "unsupported"},
		{"ubuntu", "", "deb", "", "unsupported"},
		{"debian", "12", "rpm", "Debian:12", "partial"},
		{"debian", "12", "npm", "Debian:12", "no_packages"},
		{"rhel", "9", "rpm", "", "unsupported"},
		{"", "", "deb", "", "unsupported"},
	} {
		t.Run(tc.id+tc.release+tc.typ, func(t *testing.T) {
			inv, err := readInventory(strings.NewReader(`{"artifacts":[{"name":"lib","version":"1.0-r1","type":"`+tc.typ+`","metadata":{"originPackage":"src","architecture":"x86_64"}}],"distro":{"id":"`+tc.id+`","versionID":"`+tc.release+`","idLike":["debian"]}}`), 4096, 3)
			if err != nil {
				t.Fatal(err)
			}
			s := new(Scanner)
			v := new(fixtureVendor)
			s.EnableOSScan(v, false)
			r := &models.ScanResult{ScannedAt: time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)}
			apps, err := s.scanOS(t.Context(), inv, r)
			info := r.ImageOS
			if err != nil || info.Ecosystem != tc.eco || info.Coverage != tc.coverage || info.Recommendation != "" || (len(v.packages) > 0) != (tc.coverage == "checked") || (len(r.Errors) > 0) != (tc.coverage != "checked") || (len(apps) > 0) != (tc.typ == "npm") {
				t.Fatalf("%+v %v", info, err)
			}
			if tc.typ == "apk" && (inv.packages[0].Origin != "src" || info.Architecture != "x86_64") {
				t.Fatal(inv.packages)
			}
		})
	}
}

func TestLifecycleBoundary(t *testing.T) {
	for _, tc := range []struct {
		day, want string
		recommend bool
	}{
		{"2026-08-31", "supported", false}, {"2026-09-01", "end_of_life", true}, {"2031-01-01", "end_of_life", false},
	} {
		info := &models.ImageOS{Distribution: "debian", Release: "11"}
		distributions["debian"].identify(info, tc.day, true)
		if info.Lifecycle != tc.want || (info.Recommendation != "") != tc.recommend {
			t.Fatalf("%s %+v", tc.day, info)
		}
	}
}

func TestInventoryRejectsIncompleteAndExcessiveData(t *testing.T) {
	for _, raw := range []string{`{}`, `[]`, `{"artifacts":null}`, `{"artifacts":[]}{}`, `{"artifacts":[],"artifacts":[]}`, `{"artifacts":[{},{}]}`, `{"artifacts":[{"type":"apk"}]}`, `{"artifacts":[],"distro":{"id":"bad\u001b"}}`, `{"artifacts":[{"type":"deb","metadata":{"source":{}}}]}`, `{"artifacts":[]}` + strings.Repeat(" ", 512)} {
		if _, err := readInventory(strings.NewReader(raw), 256, 1); err == nil {
			t.Errorf("accepted %.50q", raw)
		}
	}
}

func TestSyftCancellationAndMalformedOutput(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	s := NewScanner("fixture:local", false, nil)
	for _, script := range []string{"exec /bin/sleep 30", "echo '[]'\nexec /bin/sleep 30"} {
		if err := os.WriteFile(filepath.Join(dir, "syft"), []byte("#!/bin/sh\n"+script+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		start := time.Now()
		_, err := s.Scan(ctx)
		cancel()
		if err == nil || time.Since(start) > 3*time.Second {
			t.Fatalf("child not stopped promptly: %v", err)
		}
	}
}
