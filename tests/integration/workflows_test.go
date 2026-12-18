//go:build integration

package integration

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Calsoft-Pvt-Ltd/calvigil/pkg/report"
)

func writeFixture(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readArtifact(t *testing.T, path string) []byte {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("%s mode = %o, want 0600", filepath.Base(path), info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func decodeReport(t *testing.T, raw []byte) report.ScanResult {
	t.Helper()
	result, err := report.DecodeScanResult(raw)
	if err != nil {
		t.Fatalf("Enterprise cannot decode the generated report: %v", err)
	}
	return result
}

func scanToFile(t *testing.T, project, file string, flags ...string) []byte {
	t.Helper()
	args := []string{"scan", project, "--offline", "--skip-ai", "--skip-semgrep", "--format", "json", "--output", file}
	runOK(t, append(args, flags...)...)
	return readArtifact(t, file)
}

func TestScanReportCompatibility(t *testing.T) {
	for _, tc := range []struct {
		command string
		args    []string
	}{
		{"scan", []string{testdataDir(), "--offline", "--skip-ai", "--skip-semgrep"}},
		{"scan-binary", []string{binaryPath, "--offline"}},
		{"scan-license", []string{testdataDir(), "--offline"}},
		{"scan-iac", []string{testdataDir()}},
	} {
		t.Run(tc.command, func(t *testing.T) {
			args := append([]string{tc.command, "--format", "json"}, tc.args...)
			result := decodeReport(t, []byte(runOK(t, args...)))
			if tc.command == "scan-iac" {
				if len(result.Vulnerabilities) == 0 {
					t.Error("expected IaC fixture results")
				}
			} else if result.TotalPackages == 0 || result.TotalPackages != len(result.Packages) {
				t.Errorf("inventory count = %d, packages = %d", result.TotalPackages, len(result.Packages))
			}
		})
	}
}

func TestScanAndPush(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.json")
	raw := scanToFile(t, testdataDir(), path)
	decodeReport(t, raw)
	const evaluate, ingest = "/api/v1/scans:evaluate", "/api/v1/scans"
	for _, tc := range []struct {
		name, flag, message  string
		pass, redirect, fail bool
		want                 []string
	}{
		{"upload", "--fail-on-policy", "Scan pushed: test-id", true, false, false, []string{evaluate, ingest}},
		{"evaluate", "--evaluate-only", "Policy: pass", true, false, false, []string{evaluate}},
		{"blocked", "--fail-on-policy", "policy gate failed", false, false, true, []string{evaluate}},
		{"redirect", "--evaluate-only", "redirect", true, true, true, []string{evaluate}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var calls []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				calls = append(calls, r.URL.Path)
				body, err := io.ReadAll(r.Body)
				if err != nil || r.Method != http.MethodPost || !bytes.Equal(body, raw) {
					t.Error("expected the original JSON report via POST")
				}
				if r.Header.Get("Authorization") != "Bearer test-credential" ||
					r.Header.Get("Idempotency-Key") != "run-1" || r.Header.Get("X-Calvigil-Project") != "fixture" {
					t.Error("missing upload metadata or credentials")
				}
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case evaluate:
					if tc.redirect {
						http.Redirect(w, r, ingest, http.StatusTemporaryRedirect)
						return
					}
					fmt.Fprintf(w, `{"pass":%t,"policy_enabled":true}`, tc.pass)
				case ingest:
					fmt.Fprint(w, `{"scan_id":"test-id"}`)
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			env := []string{"CALVIGIL_API_KEY=test-credential", "CALVIGIL_ENTERPRISE_URL=" + server.URL, "CALVIGIL_IDEMPOTENCY_KEY=run-1"}
			out, stderr, err := runEnv(t, env, "push", path, "--project", "fixture", tc.flag)
			if (err != nil) != tc.fail || !strings.Contains(out+stderr, tc.message) {
				t.Errorf("unexpected push outcome %v, stdout %q, stderr %q", err, out, stderr)
			}
			if strings.Contains(out+stderr, "test-credential") {
				t.Error("push disclosed API key")
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(calls, tc.want) {
				t.Errorf("requests = %v, want %v", calls, tc.want)
			}
		})
	}
}

func TestSupplyChainGuardAndDiff(t *testing.T) {
	project, artifacts := t.TempDir(), t.TempDir()
	baseline, target := filepath.Join(artifacts, "base.json"), filepath.Join(artifacts, "target.json")
	manifest := filepath.Join(project, "package-lock.json")
	writeFixture(t, manifest, `{"lockfileVersion":3,"packages":{"node_modules/fixture-one":{"version":"2.0.0","license":"MIT"}}}`)
	scanToFile(t, project, baseline)
	writeFixture(t, manifest, `{"lockfileVersion":3,"packages":{"node_modules/fixture-one":{"version":"1.0.0","license":"MIT"},"node_modules/fixture-two":{"version":"1.0.0","license":"MIT"}}}`)
	res := decodeReport(t, scanToFile(t, project, target, "--supply-chain-guard"))
	if res.SupplyChainRisk == nil || res.TotalPackages != 2 {
		t.Fatal("missing guard results or package inventory")
	}
	diff := filepath.Join(artifacts, "diff.json")
	args := []string{"supply-chain", "diff", "--baseline-report", baseline, "--target-report", target}
	runOK(t, append(args, "--format", "json", "--output", diff)...)
	var risk report.SupplyChainRisk
	if err := json.Unmarshal(readArtifact(t, diff), &risk); err != nil {
		t.Fatal(err)
	}
	found := map[string]string{}
	for _, f := range risk.Findings {
		found[f.ID] = f.Package.Name
	}
	if found["SCM-101"] != "fixture-two" || found["SCM-102"] != "fixture-one" || risk.Decision != "review_before_merge" {
		t.Errorf("unexpected drift %v, decision %q", found, risk.Decision)
	}
	if out := runOK(t, args...); !strings.Contains(out, "SCM-101") || !strings.Contains(out, "SCM-102") {
		t.Errorf("missing drift in table: %s", out)
	}
}

func TestCustomRulesAndSourceTracking(t *testing.T) {
	project := t.TempDir()
	rules := filepath.Join(project, "rules.yaml")
	writeFixture(t, rules, `rules:
  - id: CUSTOM-MARKER
    name: Test marker
    description: Local test fixture
    pattern: CALVIGIL_MARKER
    severity: HIGH
    languages: [".go"]
`)
	for _, file := range []string{"main.go", "main_test.go"} {
		writeFixture(t, filepath.Join(project, file), "package main\nconst marker = \"CALVIGIL_MARKER\"\n")
	}
	args := []string{"scan", project, "--offline", "--skip-semgrep", "--disable-builtin-patterns", "--pattern-rules", rules, "--format", "json"}
	var blocked report.ScanResult
	if err := json.Unmarshal([]byte(runOK(t, args...)), &blocked); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(blocked.Errors, " "), "--trust-project-rules") || len(blocked.Vulnerabilities) != 0 {
		t.Fatalf("expected untrusted project rules to be ignored, errors = %v", blocked.Errors)
	}
	args = append(args, "--trust-project-rules")
	result := decodeReport(t, []byte(runOK(t, args...)))
	if len(result.Vulnerabilities) != 2 {
		t.Fatalf("expected both source files to match, got %v", result.Vulnerabilities)
	}
	filtered := decodeReport(t, []byte(runOK(t, append(args, "--skip-tests", "--severity", "high")...)))
	if len(filtered.Vulnerabilities) != 1 {
		t.Fatal("test-file filtering did not preserve exactly one finding")
	}
	v := filtered.Vulnerabilities[0]
	if v.ID != "CUSTOM-MARKER" || v.Source != report.SourcePatternMatch || filepath.Base(v.FilePath) != "main.go" || v.StartLine != 2 {
		t.Errorf("unexpected source evidence: %+v", v)
	}
}

func TestHTMLReport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scan.html")
	writeFixture(t, path, "old report")
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	runOK(t, "scan", testdataDir(), "--offline", "--skip-ai", "--skip-semgrep", "--format", "html", "--output", path)
	html := string(readArtifact(t, path))
	if !strings.Contains(html, "<title>Calvigil Security Report") || !strings.Contains(html, "</html>") || !strings.Contains(html, "testdata") {
		t.Fatal("expected a complete HTML report for the fixture")
	}
}

func TestPDFReport(t *testing.T) {
	if os.Getenv("CALVIGIL_TEST_PDF_CHROME") != "1" {
		t.Skip("make regression enables the Chrome CLI test")
	}
	path := filepath.Join(t.TempDir(), "scan.pdf")
	// Only the PDF test needs host tools for the Chrome launcher.
	_, stderr, err := runEnv(t, []string{"PATH=" + os.Getenv("PATH")}, "scan", testdataDir(),
		"--offline", "--skip-ai", "--skip-semgrep", "--format", "pdf", "--output", path)
	if err != nil {
		t.Fatalf("PDF export: %v: %s", err, stderr)
	}
	pdf := readArtifact(t, path)
	if !bytes.HasPrefix(pdf, []byte("%PDF-")) || !bytes.HasSuffix(bytes.TrimSpace(pdf), []byte("%%EOF")) {
		t.Error("expected a complete PDF file")
	}
}

func TestPushRejectsExport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sbom.json")
	runOK(t, "scan", testdataDir(), "--offline", "--skip-ai", "--skip-semgrep", "--format", "cyclonedx", "--output", path)
	_, stderr, err := runEnv(t, []string{"CALVIGIL_API_KEY=test-only"}, "push", path, "--server-url", "http://127.0.0.1:1")
	if err == nil || !strings.Contains(stderr, "CycloneDX is an export artifact") {
		t.Fatalf("expected local rejection of an SBOM, got %v, %s", err, stderr)
	}
}

func TestConfigRuntimeCredentials(t *testing.T) {
	runOK(t, "config", "set", "enterprise-key", "stored-1234")
	env := []string{"CALVIGIL_API_KEY=temporary-5678"}
	out, stderr, err := runEnv(t, env, "config", "set", "enterprise-url", "https://example.invalid")
	if err != nil || strings.Contains(out+stderr, "temporary-5678") {
		t.Fatal("config update failed or disclosed a temporary credential")
	}
	out, _, err = runEnv(t, env, "config", "get", "enterprise-key")
	if err != nil || strings.TrimSpace(out) != "****5678" {
		t.Error("temporary Enterprise key should take precedence and be masked")
	}
	if got := strings.TrimSpace(runOK(t, "config", "get", "enterprise-key")); got != "****1234" {
		t.Error("temporary Enterprise key replaced the saved credential")
	}
}
