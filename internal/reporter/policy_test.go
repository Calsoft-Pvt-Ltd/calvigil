package reporter

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/Calsoft-Pvt-Ltd/calvigil/internal/models"
	"github.com/Calsoft-Pvt-Ltd/calvigil/pkg/report"
)

func TestPolicyReports(t *testing.T) {
	now := time.Now().UTC()
	p := models.Package{Name: "fixture", Version: "1.0-r2", Kind: "os", Ecosystem: models.EcosystemAPK, Origin: "source", Architecture: "x86_64"}
	result := &models.ScanResult{ProjectPath: "image:example", ScannedAt: now, TotalPackages: 1, Packages: []models.Package{p}, Ecosystems: []models.Ecosystem{p.Ecosystem},
		ImageOS:         &models.ImageOS{Distribution: "alpine", Release: "3.22", Architecture: "amd64", Lifecycle: "supported", SupportEnd: "2027-05-01", Coverage: "checked", OSPackages: 1, CheckedPackages: 1, Recommendation: "Refresh base"},
		Cooldown:        &models.Cooldown{Minimum: "72h", Policy: "block", Decision: "block_release", Unknown: 1, Checks: []models.PackageAge{{Package: models.Package{Name: "test", Version: "1.0", Ecosystem: models.EcosystemPyPI}, Status: "unknown", Reason: "Check date", Exception: &models.AgeException{Owner: "test", Justification: "emergency", ExpiresAt: now}}}},
		Prioritization:  &models.Prioritization{Highest: "high", Environment: "production", Evaluated: 1, Pass: true},
		Vulnerabilities: []models.Vulnerability{{ID: "ALPINE-fixture", Package: p, FixedIn: "1.0-r3", Severity: models.SeverityMedium, Source: models.SourceOSV, Priority: "high", Risk: &models.RiskEvidence{Score: 65, Factors: []string{"EPSS current"}, Action: "Review patch"}}}}
	for _, format := range []string{"table", "json", "html", "sarif", "pdf"} {
		var b bytes.Buffer
		if format == "pdf" {
			html, err := renderPDFSourceHTML(buildPDFReportData(result))
			if err != nil {
				t.Fatal(err)
			}
			b.WriteString(string(html))
		} else if err := ForFormat(format).Report(result, &b); err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"Refresh base", "ALPINE-fixture", "1.0-r3", "EPSS current", "Review patch", "block_release", "Check date"} {
			if !strings.Contains(b.String(), want) {
				t.Errorf("%s missing %q", format, want)
			}
		}
		if format == "json" {
			decoded, err := report.DecodeScanResult(b.Bytes())
			if err != nil || decoded.ImageOS == nil || decoded.Prioritization == nil || decoded.Cooldown == nil || decoded.Vulnerabilities[0].Risk == nil {
				t.Fatal(err)
			}
		}
	}
}

func TestNoCleanReportOnMissingCoverage(t *testing.T) {
	result := &models.ScanResult{ImageOS: &models.ImageOS{Coverage: "unsupported", Distribution: "<script>alert(1)</script>", Lifecycle: "unknown"}}
	for _, format := range []string{"table", "html"} {
		var b bytes.Buffer
		if err := ForFormat(format).Report(result, &b); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(b.String(), "OS coverage requires review") || strings.Contains(b.String(), "No vulnerabilities found") || (format == "html" && strings.Contains(b.String(), "<script>alert(1)</script>")) {
			t.Error(format)
		}
	}
	if buildPDFReportData(result).Gate.Class == "ok" {
		t.Fatal("missing OS coverage passed")
	}
}
