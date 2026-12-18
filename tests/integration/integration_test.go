//go:build integration

package integration

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

var suiteDir, binaryPath string

func TestMain(m *testing.M) {
	// Two tests install this executable as a local tool with canned output.
	switch strings.TrimSuffix(filepath.Base(os.Args[0]), ".exe") {
	case "syft", "semgrep":
		os.Exit(runFixtureTool())
	}
	os.Exit(runSuite(m))
}

func runSuite(m *testing.M) int {
	var err error
	suiteDir, err = os.MkdirTemp("", "calvigil-integration-*")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(suiteDir)
	binaryPath = filepath.Join(suiteDir, "calvigil")
	if runtime.GOOS == "windows" {
		binaryPath += ".exe"
	}
	build := exec.Command("go", "build", "-o", binaryPath, ".")
	build.Dir = filepath.Join(testdataDir(), "..", "..", "..")
	build.Stdout, build.Stderr = os.Stdout, os.Stderr
	if err := build.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "build scanner:", err)
		return 1
	}
	return m.Run()
}

func testdataDir() string {
	_, thisFile, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(thisFile), "testdata")
}

func run(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	return runEnv(t, nil, args...)
}

func runEnv(t *testing.T, env []string, args ...string) (string, string, error) {
	t.Helper()
	// Calls in a single test share config, but never the user's credentials,
	// installed scanner tools, cache or working directory.
	home := filepath.Join(suiteDir, t.Name())
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), binaryPath, args...)
	cmd.Dir = home
	cmd.Env = []string{"HOME=" + home, "USERPROFILE=" + home, "CALVIGIL_SECRET_BACKEND=file", "PATH=" + filepath.Join(home, "tools")}
	for _, key := range []string{"TMPDIR", "TMP", "TEMP", "SystemRoot", "CHROME_PATH"} {
		if v := os.Getenv(key); v != "" {
			cmd.Env = append(cmd.Env, key+"="+v)
		}
	}
	cmd.Env = append(cmd.Env, env...)
	var outBuf, errBuf strings.Builder
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	return outBuf.String(), errBuf.String(), err
}

func runOK(t *testing.T, args ...string) string {
	t.Helper()
	stdout, stderr, err := run(t, args...)
	if err != nil {
		t.Fatalf("command failed: %v\nstdout: %s\nstderr: %s", err, stdout, stderr)
	}
	return stdout
}

// ── 1. CLI basics ───────────────────────────────────────────────────────────

func TestVersionCommand(t *testing.T) {
	out := runOK(t, "version")
	if !strings.Contains(out, "calvigil") {
		t.Errorf("version output should contain 'calvigil', got: %s", out)
	}
}

func TestRootHelpCommand(t *testing.T) {
	out := runOK(t, "--help")
	for _, want := range []string{"scan", "scan-iac", "scan-binary", "scan-license", "scan-image", "config", "version", "supply-chain", "push"} {
		if !strings.Contains(out, want) {
			t.Errorf("help output should mention %q", want)
		}
	}
}

func TestScanHelp(t *testing.T) {
	out := runOK(t, "scan", "--help")
	for _, flag := range []string{
		"--format", "--severity", "--skip-ai", "--skip-deps",
		"--skip-semgrep", "--verify-integrity", "--no-cache",
		"--check-licenses", "--provider", "--offline",
	} {
		if !strings.Contains(out, flag) {
			t.Errorf("scan --help should mention %s", flag)
		}
	}
}

func TestScanInvalidPath(t *testing.T) {
	_, _, err := run(t, "scan", "/nonexistent/path/that/does/not/exist")
	if err == nil {
		t.Error("scan with invalid path should fail")
	}
}

func TestScanInvalidFormat(t *testing.T) {
	_, _, err := run(t, "scan", testdataDir(),
		"--offline", "--skip-ai", "--skip-semgrep", "--format", "doesnotexist", "--no-cache")
	if err != nil {
		t.Errorf("scan with unknown format should not crash: %v", err)
	}
}

// ── 2. Ecosystem detection & dependency parsing ─────────────────────────────

func TestScanDetectsMultiEcosystem(t *testing.T) {
	out := runOK(t, "scan", testdataDir(),
		"--offline", "--skip-ai", "--skip-semgrep", "--format", "json", "--no-cache")

	var result map[string]interface{}
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}

	ecosystems, ok := result["ecosystems"].([]interface{})
	if !ok {
		t.Fatal("JSON output should contain 'ecosystems' array")
	}
	ecoSet := make(map[string]bool)
	for _, e := range ecosystems {
		ecoSet[e.(string)] = true
	}
	for _, want := range []string{"Go", "npm", "PyPI", "crates.io", "Maven"} {
		if !ecoSet[want] {
			t.Errorf("expected ecosystem %q in output, found: %v", want, ecoSet)
		}
	}
}

func TestScanCountsPackages(t *testing.T) {
	out := runOK(t, "scan", testdataDir(),
		"--offline", "--skip-ai", "--skip-semgrep", "--format", "json", "--no-cache")

	var result map[string]interface{}
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}
	total, ok := result["total_packages"].(float64)
	if !ok || total < 5 {
		t.Errorf("expected at least 5 packages, got %.0f", total)
	}
}

// ── 3. Output format validation ─────────────────────────────────────────────

func TestOutputFormatJSON(t *testing.T) {
	out := runOK(t, "scan", testdataDir(),
		"--offline", "--skip-ai", "--skip-semgrep", "--format", "json", "--no-cache")
	var result map[string]interface{}
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("JSON output should be valid JSON: %v", err)
	}
	for _, key := range []string{"project_path", "ecosystems", "total_packages", "vulnerabilities", "scanned_at", "duration"} {
		if _, exists := result[key]; !exists {
			t.Errorf("JSON output missing key %q", key)
		}
	}
}

func TestOutputFormatSARIF(t *testing.T) {
	out := runOK(t, "scan", testdataDir(),
		"--offline", "--skip-ai", "--skip-semgrep", "--format", "sarif", "--no-cache")
	var sarif map[string]interface{}
	if err := json.Unmarshal([]byte(out), &sarif); err != nil {
		t.Fatalf("SARIF output should be valid JSON: %v", err)
	}
	if v, ok := sarif["version"].(string); !ok || v != "2.1.0" {
		t.Errorf("SARIF version should be 2.1.0, got %v", sarif["version"])
	}
	if _, ok := sarif["runs"].([]interface{}); !ok {
		t.Error("SARIF output should contain 'runs' array")
	}
}

func TestOutputFormatCycloneDX(t *testing.T) {
	out := runOK(t, "scan", testdataDir(),
		"--offline", "--skip-ai", "--skip-semgrep", "--format", "cyclonedx", "--no-cache")
	var cdx map[string]interface{}
	if err := json.Unmarshal([]byte(out), &cdx); err != nil {
		t.Fatalf("CycloneDX output should be valid JSON: %v", err)
	}
	if components, ok := cdx["components"].([]any); !ok || len(components) == 0 || cdx["bomFormat"] != "CycloneDX" {
		t.Error("expected a CycloneDX inventory with components")
	}
}

func TestOutputFormatOpenVEX(t *testing.T) {
	out := runOK(t, "scan", testdataDir(),
		"--offline", "--skip-ai", "--skip-semgrep", "--format", "openvex", "--no-cache")
	var vex map[string]interface{}
	if err := json.Unmarshal([]byte(out), &vex); err != nil {
		t.Fatalf("OpenVEX output should be valid JSON: %v", err)
	}
	if statements, ok := vex["statements"].([]any); !ok || len(statements) != 0 || vex["@context"] != "https://openvex.dev/ns/v0.2.0" {
		t.Error("expected an OpenVEX document with an empty statement list")
	}
}

func TestOutputFormatSPDX(t *testing.T) {
	out := runOK(t, "scan", testdataDir(),
		"--offline", "--skip-ai", "--skip-semgrep", "--format", "spdx", "--no-cache")
	var spdx map[string]interface{}
	if err := json.Unmarshal([]byte(out), &spdx); err != nil {
		t.Fatalf("SPDX output should be valid JSON: %v", err)
	}
	if packages, ok := spdx["packages"].([]any); !ok || len(packages) < 2 || spdx["spdxVersion"] != "SPDX-2.3" {
		t.Error("expected SPDX 2.3 with project and dependency packages")
	}
}

func TestOutputFormatTable(t *testing.T) {
	out := runOK(t, "scan", testdataDir(),
		"--offline", "--skip-ai", "--skip-semgrep", "--format", "table", "--no-cache")
	if !strings.Contains(out, "vulnerabilit") &&
		!strings.Contains(out, "Scan Results") &&
		!strings.Contains(out, "No vulnerabilities") {
		t.Error("table output should contain vulnerability-related text")
	}
}

func TestOutputToFile(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "output.json")
	runOK(t, "scan", testdataDir(),
		"--offline", "--skip-ai", "--skip-semgrep", "--format", "json", "--output", tmp, "--no-cache")

	data, err := os.ReadFile(tmp)
	if err != nil {
		t.Fatalf("output file should exist: %v", err)
	}
	var result map[string]interface{}
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatalf("output file should contain valid JSON: %v", err)
	}
}

// ── 4. Severity filtering ───────────────────────────────────────────────────

func TestSeverityFilterHigh(t *testing.T) {
	out := runOK(t, "scan", testdataDir(),
		"--offline", "--skip-ai", "--skip-semgrep", "--format", "json", "--severity", "high", "--no-cache")

	var result struct {
		Vulnerabilities []struct {
			Severity string `json:"severity"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	for _, v := range result.Vulnerabilities {
		sev := strings.ToUpper(v.Severity)
		if sev != "HIGH" && sev != "CRITICAL" {
			t.Errorf("with --severity high, found vuln with severity %s", v.Severity)
		}
	}
}

func TestSeverityFilterCritical(t *testing.T) {
	out := runOK(t, "scan", testdataDir(),
		"--offline", "--skip-ai", "--skip-semgrep", "--format", "json", "--severity", "critical", "--no-cache")

	var result struct {
		Vulnerabilities []struct {
			Severity string `json:"severity"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	for _, v := range result.Vulnerabilities {
		if strings.ToUpper(v.Severity) != "CRITICAL" {
			t.Errorf("with --severity critical, found vuln with severity %s", v.Severity)
		}
	}
}

// ── 5. Supply chain: phantom dependency detection ───────────────────────────

func TestPhantomDependencyDetection(t *testing.T) {
	phantomDir := filepath.Join(testdataDir(), "phantom")
	out := runOK(t, "scan", phantomDir,
		"--offline", "--skip-ai", "--skip-semgrep", "--format", "json", "--no-cache")

	var result struct {
		ConsistencyIssues []struct {
			Package struct {
				Name string `json:"name"`
			} `json:"package"`
			Reason string `json:"reason"`
		} `json:"consistency_issues"`
	}
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}

	found := false
	for _, issue := range result.ConsistencyIssues {
		if issue.Package.Name == "sneaky-inject" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected 'sneaky-inject' to be flagged as phantom dependency")
	}
}

func TestPhantomTransitiveNotFlagged(t *testing.T) {
	phantomDir := filepath.Join(testdataDir(), "phantom")
	out := runOK(t, "scan", phantomDir,
		"--offline", "--skip-ai", "--skip-semgrep", "--format", "json", "--no-cache")

	var result struct {
		ConsistencyIssues []struct {
			Package struct {
				Name string `json:"name"`
			} `json:"package"`
		} `json:"consistency_issues"`
	}
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	for _, issue := range result.ConsistencyIssues {
		if issue.Package.Name == "cookie" {
			t.Error("transitive dep 'cookie' should NOT be flagged as phantom")
		}
	}
}

// ── 6. Supply chain: integrity verification ─────────────────────────────────

func TestIntegrityVerificationTableOutput(t *testing.T) {
	// Cargo integrity is local. An omitted checksum must be reported even
	// when dependency matching is skipped.
	dir := t.TempDir()
	writeFixture(t, filepath.Join(dir, "Cargo.lock"), `[[package]]
name = "app"
version = "1.0.0"
dependencies = [
 "fixture-crate",
]

[[package]]
name = "fixture-crate"
version = "1.0.0"
`)
	stdout := runOK(t, "scan", dir, "--skip-deps", "--skip-ai", "--skip-semgrep", "--verify-integrity", "--no-cache")
	if !strings.Contains(stdout, "Integrity") || !strings.Contains(stdout, "fixture-crate") {
		t.Fatalf("missing local integrity result: %s", stdout)
	}
}

func TestSkipDepsWithVerifyIntegrity(t *testing.T) {
	out := runOK(t, "scan", testdataDir(),
		"--offline", "--skip-deps", "--skip-ai", "--skip-semgrep",
		"--verify-integrity", "--format", "json", "--no-cache")

	var result struct {
		TotalPackages int `json:"total_packages"`
	}
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if result.TotalPackages == 0 {
		t.Error("--skip-deps + --verify-integrity should still parse packages")
	}
}

// ── 7. IaC scanning ────────────────────────────────────────────────────────

func TestIaCScanFindsIssues(t *testing.T) {
	out := runOK(t, "scan-iac", testdataDir(), "--format", "json")

	var result struct {
		Vulnerabilities []struct {
			ID       string `json:"id"`
			Summary  string `json:"summary"`
			FilePath string `json:"file_path"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if len(result.Vulnerabilities) == 0 {
		t.Fatal("IaC scan should find misconfigurations in Dockerfile and insecure.tf")
	}

	foundDockerfile := false
	foundTerraform := false
	for _, v := range result.Vulnerabilities {
		if strings.Contains(v.FilePath, "Dockerfile") {
			foundDockerfile = true
		}
		if strings.Contains(v.FilePath, ".tf") {
			foundTerraform = true
		}
	}
	if !foundDockerfile {
		t.Error("expected IaC findings from Dockerfile")
	}
	if !foundTerraform {
		t.Error("expected IaC findings from insecure.tf")
	}
}

func TestIaCScanSeverityFilter(t *testing.T) {
	out := runOK(t, "scan-iac", testdataDir(), "--format", "json", "--severity", "high")

	var result struct {
		Vulnerabilities []struct {
			Severity string `json:"severity"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	for _, v := range result.Vulnerabilities {
		sev := strings.ToUpper(v.Severity)
		if sev != "HIGH" && sev != "CRITICAL" {
			t.Errorf("with --severity high, found IaC vuln with severity %s", v.Severity)
		}
	}
}

func TestIaCScanSARIF(t *testing.T) {
	out := runOK(t, "scan-iac", testdataDir(), "--format", "sarif")
	var sarif map[string]interface{}
	if err := json.Unmarshal([]byte(out), &sarif); err != nil {
		t.Fatalf("IaC scan SARIF should be valid JSON: %v", err)
	}
	if v, _ := sarif["version"].(string); v != "2.1.0" {
		t.Errorf("SARIF version should be 2.1.0, got %v", sarif["version"])
	}
}

func TestIaCScanInvalidPath(t *testing.T) {
	_, _, err := run(t, "scan-iac", "/nonexistent/path")
	if err == nil {
		t.Error("scan-iac with invalid path should fail")
	}
}

func TestIaCJSONStructure(t *testing.T) {
	out := runOK(t, "scan-iac", testdataDir(), "--format", "json")

	var result struct {
		Vulnerabilities []struct {
			ID        string `json:"id"`
			Severity  string `json:"severity"`
			Summary   string `json:"summary"`
			FilePath  string `json:"file_path"`
			StartLine int    `json:"start_line"`
			Source    string `json:"source"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	for _, v := range result.Vulnerabilities {
		if v.Source != "iac" {
			t.Errorf("IaC vuln %s should have source 'iac', got %q", v.ID, v.Source)
		}
		if v.FilePath == "" {
			t.Errorf("IaC vuln %s should have a file_path", v.ID)
		}
		if v.StartLine == 0 {
			t.Errorf("IaC vuln %s should have a start_line", v.ID)
		}
	}
}

// ── 8. License scanning ────────────────────────────────────────────────────

func TestLicenseScanBasic(t *testing.T) {
	out := runOK(t, "scan-license", testdataDir(), "--offline", "--format", "json")

	var result struct {
		LicenseOnly   bool `json:"license_only"`
		TotalPackages int  `json:"total_packages"`
	}
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if !result.LicenseOnly {
		t.Error("scan-license should set license_only=true")
	}
	if result.TotalPackages == 0 {
		t.Error("scan-license should discover packages")
	}
}

// ── 9. Config commands ──────────────────────────────────────────────────────

func TestConfigSetAndGet(t *testing.T) {
	runOK(t, "config", "set", "openai-model", "gpt-4-turbo-test")
	out := runOK(t, "config", "get", "openai-model")
	if !strings.Contains(out, "gpt-4-turbo-test") {
		t.Errorf("config get should return 'gpt-4-turbo-test', got: %s", out)
	}
	runOK(t, "config", "set", "openai-model", "gpt-4")
}

func TestConfigInvalidKey(t *testing.T) {
	_, _, err := run(t, "config", "set", "nonexistent-key", "value")
	if err == nil {
		t.Error("config set with invalid key should fail")
	}
}

func TestConfigGetInvalidKey(t *testing.T) {
	_, _, err := run(t, "config", "get", "nonexistent-key")
	if err == nil {
		t.Error("config get with invalid key should fail")
	}
}

// ── 10. PURL generation ────────────────────────────────────────────────────

func TestPURLsInJSON(t *testing.T) {
	out := runOK(t, "scan", testdataDir(),
		"--offline", "--skip-ai", "--skip-semgrep", "--format", "json", "--no-cache")

	var result struct {
		Packages []struct {
			Name string `json:"name"`
			PURL string `json:"purl"`
		} `json:"packages"`
	}
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if len(result.Packages) == 0 {
		t.Fatal("no packages in output to check PURLs")
	}
	for _, pkg := range result.Packages {
		if pkg.PURL == "" {
			t.Errorf("package %q should have a PURL", pkg.Name)
		}
		if !strings.HasPrefix(pkg.PURL, "pkg:") {
			t.Errorf("PURL for %q should start with 'pkg:', got %q", pkg.Name, pkg.PURL)
		}
	}
}

// ── 11. Transitive dependency detection ─────────────────────────────────────

func TestTransitiveDepsInJSON(t *testing.T) {
	out := runOK(t, "scan", testdataDir(),
		"--offline", "--skip-ai", "--skip-semgrep", "--format", "json", "--no-cache")

	var result struct {
		Packages []struct {
			Name     string `json:"name"`
			Indirect bool   `json:"indirect"`
		} `json:"packages"`
	}
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}

	directCount, transitiveCount := 0, 0
	for _, pkg := range result.Packages {
		if pkg.Indirect {
			transitiveCount++
		} else {
			directCount++
		}
	}
	if directCount == 0 {
		t.Error("expected at least some direct dependencies")
	}
	if transitiveCount == 0 {
		t.Error("expected at least some transitive dependencies")
	}
}

// ── 13. Verbose mode ────────────────────────────────────────────────────────

func TestVerboseOutput(t *testing.T) {
	_, stderr, err := run(t, "scan", testdataDir(),
		"--offline", "--skip-ai", "--skip-semgrep", "-v", "--no-cache")
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	for _, want := range []string{"Detecting", "Parsing", "packages"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("verbose stderr should contain %q", want)
		}
	}
}

// ── 14. Cache behaviour ────────────────────────────────────────────────────

func TestNoCacheFlag(t *testing.T) {
	out1 := runOK(t, "scan", testdataDir(),
		"--offline", "--skip-ai", "--skip-semgrep", "--format", "json")
	out2 := runOK(t, "scan", testdataDir(),
		"--offline", "--skip-ai", "--skip-semgrep", "--format", "json", "--no-cache")

	var r1, r2 map[string]interface{}
	if err := json.Unmarshal([]byte(out1), &r1); err != nil {
		t.Fatalf("run 1 invalid JSON: %v", err)
	}
	if err := json.Unmarshal([]byte(out2), &r2); err != nil {
		t.Fatalf("run 2 invalid JSON: %v", err)
	}
	if r1["total_packages"] != r2["total_packages"] {
		t.Errorf("cache vs no-cache should return same package count: %v vs %v",
			r1["total_packages"], r2["total_packages"])
	}
}

// ── 15. Deterministic output ────────────────────────────────────────────────

func TestDeterministicOutput(t *testing.T) {
	out1 := runOK(t, "scan", testdataDir(),
		"--offline", "--skip-ai", "--skip-semgrep", "--format", "json", "--no-cache")
	out2 := runOK(t, "scan", testdataDir(),
		"--offline", "--skip-ai", "--skip-semgrep", "--format", "json", "--no-cache")

	var r1, r2 struct {
		TotalPackages int      `json:"total_packages"`
		Ecosystems    []string `json:"ecosystems"`
	}
	json.Unmarshal([]byte(out1), &r1)
	json.Unmarshal([]byte(out2), &r2)

	if r1.TotalPackages != r2.TotalPackages {
		t.Errorf("two scans should yield same package count: %d vs %d",
			r1.TotalPackages, r2.TotalPackages)
	}
	if len(r1.Ecosystems) != len(r2.Ecosystems) {
		t.Errorf("two scans should yield same ecosystem count: %d vs %d",
			len(r1.Ecosystems), len(r2.Ecosystems))
	}
}

// ── 16. JSON output structural completeness ─────────────────────────────────

func TestJSONOutputStructure(t *testing.T) {
	out := runOK(t, "scan", testdataDir(),
		"--offline", "--skip-ai", "--skip-semgrep", "--format", "json", "--no-cache")

	var result struct {
		ProjectPath     string `json:"project_path"`
		TotalPackages   int    `json:"total_packages"`
		ScannedAt       string `json:"scanned_at"`
		Vulnerabilities []struct {
			ID      string `json:"id"`
			Source  string `json:"source"`
			Package struct {
				Name string `json:"name"`
			} `json:"package"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if result.ProjectPath == "" {
		t.Error("project_path should not be empty")
	}
	if result.ScannedAt == "" {
		t.Error("scanned_at should not be empty")
	}
	if result.TotalPackages == 0 {
		t.Error("total_packages should be > 0")
	}
	for _, v := range result.Vulnerabilities {
		if v.ID == "" {
			t.Error("vulnerability ID should not be empty")
		}
		if v.Package.Name == "" {
			t.Error("vulnerability package name should not be empty")
		}
		if v.Source == "" {
			t.Error("vulnerability source should not be empty")
		}
	}
}

// ── 17. Integrity hash parsing ──────────────────────────────────────────────

func TestNpmIntegrityInPackages(t *testing.T) {
	out := runOK(t, "scan", testdataDir(),
		"--offline", "--skip-ai", "--skip-semgrep", "--format", "json", "--no-cache")

	var result struct {
		Packages []struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
			Integrity string `json:"integrity"`
		} `json:"packages"`
	}
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	integrityCount := 0
	for _, pkg := range result.Packages {
		if pkg.Ecosystem == "npm" && pkg.Integrity != "" {
			integrityCount++
		}
	}
	if integrityCount < 2 {
		t.Errorf("expected at least 2 npm packages with integrity hashes, got %d", integrityCount)
	}
}

func TestCargoChecksumInPackages(t *testing.T) {
	out := runOK(t, "scan", testdataDir(),
		"--offline", "--skip-ai", "--skip-semgrep", "--format", "json", "--no-cache")

	var result struct {
		Packages []struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
			Integrity string `json:"integrity"`
		} `json:"packages"`
	}
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	checksumCount := 0
	for _, pkg := range result.Packages {
		if pkg.Ecosystem == "crates.io" && strings.HasPrefix(pkg.Integrity, "sha256-") {
			checksumCount++
		}
	}
	if checksumCount < 2 {
		t.Errorf("expected at least 2 crates.io packages with sha256- checksums, got %d", checksumCount)
	}
}

// ── 18. scan-binary command ─────────────────────────────────────────────────

func TestScanBinaryHelp(t *testing.T) {
	out := runOK(t, "scan-binary", "--help")
	for _, want := range []string{"--format", "--output", "--severity", "--offline", "scan-binary"} {
		if !strings.Contains(out, want) {
			t.Errorf("scan-binary --help should mention %q", want)
		}
	}
}

func TestScanBinaryInvalidPath(t *testing.T) {
	_, _, err := run(t, "scan-binary", "/nonexistent/binary/path")
	if err == nil {
		t.Error("scan-binary with nonexistent path should fail")
	}
}

func TestScanBinaryOnSelf(t *testing.T) {
	// Scan the calvigil binary itself — it is a Go binary with embedded buildinfo
	bin := binaryPath
	out := runOK(t, "scan-binary", bin, "--offline", "--format", "json")

	var result struct {
		TotalPackages   int      `json:"total_packages"`
		Ecosystems      []string `json:"ecosystems"`
		Vulnerabilities []struct {
			ID string `json:"id"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("scan-binary JSON output invalid: %v", err)
	}
	if result.TotalPackages == 0 {
		t.Error("scan-binary on calvigil binary should find embedded Go packages")
	}
	found := false
	for _, eco := range result.Ecosystems {
		if eco == "Go" {
			found = true
		}
	}
	if !found {
		t.Errorf("scan-binary should detect Go ecosystem, got: %v", result.Ecosystems)
	}
}

func TestScanBinarySeverityFilter(t *testing.T) {
	bin := binaryPath
	out := runOK(t, "scan-binary", bin, "--offline", "--format", "json", "--severity", "critical")

	var result struct {
		Vulnerabilities []struct {
			Severity string `json:"severity"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	for _, v := range result.Vulnerabilities {
		if strings.ToUpper(v.Severity) != "CRITICAL" {
			t.Errorf("with --severity critical, found vuln with severity %s", v.Severity)
		}
	}
}

func TestScanBinaryOutputToFile(t *testing.T) {
	bin := binaryPath
	tmp := filepath.Join(t.TempDir(), "binary-scan.json")
	runOK(t, "scan-binary", bin, "--offline", "--format", "json", "--output", tmp)

	data, err := os.ReadFile(tmp)
	if err != nil {
		t.Fatalf("output file should exist: %v", err)
	}
	var result map[string]interface{}
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatalf("output file should contain valid JSON: %v", err)
	}
}

func TestScanBinarySARIF(t *testing.T) {
	bin := binaryPath
	out := runOK(t, "scan-binary", bin, "--offline", "--format", "sarif")

	var sarif map[string]interface{}
	if err := json.Unmarshal([]byte(out), &sarif); err != nil {
		t.Fatalf("SARIF output should be valid JSON: %v", err)
	}
	if v, _ := sarif["version"].(string); v != "2.1.0" {
		t.Errorf("SARIF version should be 2.1.0, got %v", sarif["version"])
	}
}

// ── 19. scan-image command ──────────────────────────────────────────────────

func TestScanImageHelp(t *testing.T) {
	out := runOK(t, "scan-image", "--help")
	for _, want := range []string{"--format", "--output", "--severity", "--offline", "scan-image", "syft"} {
		if !strings.Contains(out, want) {
			t.Errorf("scan-image --help should mention %q", want)
		}
	}
}

func TestScanImageNoArgs(t *testing.T) {
	_, _, err := run(t, "scan-image")
	if err == nil {
		t.Error("scan-image without arguments should fail (requires <image> arg)")
	}
}

func TestScanImageRequiresSyft(t *testing.T) {
	_, stderr, err := run(t, "scan-image", "dir:"+testdataDir(), "--offline", "--format", "json")
	if err == nil || !strings.Contains(stderr, "syft is not installed") {
		t.Fatalf("expected actionable missing Syft error, got %v: %s", err, stderr)
	}
}

// ── 20. scan-license additional coverage ────────────────────────────────────

func TestLicenseScanRiskCopyleft(t *testing.T) {
	out := runOK(t, "scan-license", testdataDir(), "--offline", "--format", "json", "--risk", "copyleft")

	var result struct {
		LicenseIssues []struct {
			Risk string `json:"risk"`
		} `json:"license_issues"`
	}
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	for _, issue := range result.LicenseIssues {
		if strings.ToLower(issue.Risk) != "copyleft" {
			t.Errorf("with --risk copyleft, found issue with risk %q", issue.Risk)
		}
	}
}

func TestLicenseScanRiskUnknown(t *testing.T) {
	out := runOK(t, "scan-license", testdataDir(), "--offline", "--format", "json", "--risk", "unknown")

	var result struct {
		LicenseIssues []struct {
			Risk string `json:"risk"`
		} `json:"license_issues"`
	}
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	for _, issue := range result.LicenseIssues {
		if strings.ToLower(issue.Risk) != "unknown" {
			t.Errorf("with --risk unknown, found issue with risk %q", issue.Risk)
		}
	}
}

func TestLicenseScanOutputToFile(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "licenses.json")
	runOK(t, "scan-license", testdataDir(), "--offline", "--format", "json", "--output", tmp)

	data, err := os.ReadFile(tmp)
	if err != nil {
		t.Fatalf("output file should exist: %v", err)
	}
	var result map[string]interface{}
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatalf("output file should contain valid JSON: %v", err)
	}
}

func TestLicenseScanInvalidPath(t *testing.T) {
	_, _, err := run(t, "scan-license", "/nonexistent/license/path")
	if err == nil {
		t.Error("scan-license with nonexistent path should fail")
	}
}

// ── 21. scan with --check-licenses ──────────────────────────────────────────

func TestScanWithCheckLicenses(t *testing.T) {
	out := runOK(t, "scan", testdataDir(),
		"--offline", "--skip-ai", "--skip-semgrep", "--check-licenses", "--format", "json", "--no-cache")

	var result struct {
		LicenseIssues []interface{} `json:"license_issues"`
		TotalPackages int           `json:"total_packages"`
	}
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if result.TotalPackages == 0 {
		t.Error("scan with --check-licenses should detect packages")
	}
}

// ── 22. scan with --cache-ttl ───────────────────────────────────────────────

func TestScanWithCacheTTL(t *testing.T) {
	out := runOK(t, "scan", testdataDir(),
		"--offline", "--skip-ai", "--skip-semgrep", "--format", "json", "--cache-ttl", "1h")

	var result map[string]interface{}
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if result["total_packages"].(float64) < 1 {
		t.Error("scan with --cache-ttl should still find packages")
	}
}

// ── 23. AI analysis with Ollama stub ────────────────────────────────────────

// startOllamaStub starts a fake Ollama HTTP server that responds to:
//   - GET  /api/tags              → 200 OK (availability check)
//   - POST /v1/chat/completions   → AI findings JSON
func startOllamaStub(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()

	// Ollama availability check
	mux.HandleFunc("/api/tags", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"models":[{"name":"stub-model"}]}`)
	})

	// OpenAI-compatible chat completions
	mux.HandleFunc("/v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		// Return a realistic AI finding
		aiResponse := `[{"id":"AI-001","name":"SQL Injection","description":"User input concatenated into SQL query without parameterization.","severity":"CRITICAL","file":"vuln_sample.go","line":17,"recommendation":"Use parameterized queries instead of string formatting."}]`

		w.Header().Set("Content-Type", "application/json")
		resp := fmt.Sprintf(`{"choices":[{"message":{"role":"assistant","content":%s}}]}`, jsonEscape(aiResponse))
		fmt.Fprint(w, resp)
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// jsonEscape escapes a string for embedding inside a JSON string value.
func jsonEscape(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestAIScanWithOllamaStub(t *testing.T) {
	stub := startOllamaStub(t)

	out := runOK(t, "scan", testdataDir(),
		"--offline", "--skip-semgrep", "--skip-deps",
		"--provider", "ollama",
		"--ollama-url", stub.URL,
		"--ollama-model", "stub-model",
		"--format", "json", "--no-cache")

	var result struct {
		Vulnerabilities []struct {
			ID       string `json:"id"`
			Source   string `json:"source"`
			Severity string `json:"severity"`
			FilePath string `json:"file_path"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}

	// AI analysis should have produced at least one finding
	if len(result.Vulnerabilities) == 0 {
		t.Fatal("AI scan with Ollama stub should produce vulnerabilities")
	}

	// Check that at least one finding came from AI
	foundAI := false
	for _, v := range result.Vulnerabilities {
		if v.Source == "ai-analysis" {
			foundAI = true
			break
		}
	}
	if !foundAI {
		sources := make([]string, 0, len(result.Vulnerabilities))
		for _, v := range result.Vulnerabilities {
			sources = append(sources, v.Source)
		}
		t.Errorf("expected at least one AI finding, got sources: %v", sources)
	}
}

func TestAIScanWithOllamaStubVerbose(t *testing.T) {
	stub := startOllamaStub(t)

	_, stderr, err := run(t, "scan", testdataDir(),
		"--offline", "--skip-semgrep", "--skip-deps",
		"--provider", "ollama",
		"--ollama-url", stub.URL,
		"--ollama-model", "stub-model",
		"--format", "json", "--no-cache", "-v")
	if err != nil {
		t.Fatalf("AI scan failed: %v", err)
	}

	// Verbose output should mention the AI provider
	if !strings.Contains(stderr, "Ollama") && !strings.Contains(stderr, "ollama") &&
		!strings.Contains(stderr, "AI") && !strings.Contains(stderr, "code analysis") {
		t.Errorf("verbose output should mention AI/Ollama, got: %s", stderr)
	}
}

func TestAIScanSkipAIProducesNoAIFindings(t *testing.T) {
	out := runOK(t, "scan", testdataDir(),
		"--offline", "--skip-ai", "--skip-semgrep",
		"--format", "json", "--no-cache")

	var result struct {
		Vulnerabilities []struct {
			Source string `json:"source"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	for _, v := range result.Vulnerabilities {
		if v.Source == "ai-analysis" {
			t.Error("--skip-ai should not produce ai-analysis findings")
		}
	}
}

func TestAIScanProviderFlags(t *testing.T) {
	// Verify --provider openai without a key degrades gracefully (no crash)
	out := runOK(t, "scan", testdataDir(),
		"--offline", "--skip-semgrep",
		"--provider", "openai",
		"--format", "json", "--no-cache")

	var result struct {
		TotalPackages int `json:"total_packages"`
	}
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if result.TotalPackages == 0 {
		t.Error("scan with --provider openai (no key) should still find packages")
	}
}

func TestAIScanOllamaStubSARIF(t *testing.T) {
	stub := startOllamaStub(t)

	out := runOK(t, "scan", testdataDir(),
		"--offline", "--skip-semgrep", "--skip-deps",
		"--provider", "ollama",
		"--ollama-url", stub.URL,
		"--ollama-model", "stub-model",
		"--format", "sarif", "--no-cache")

	var sarif struct {
		Version string `json:"version"`
		Runs    []struct {
			Results []struct {
				RuleID string `json:"ruleId"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(out), &sarif); err != nil {
		t.Fatalf("SARIF output invalid: %v", err)
	}
	if sarif.Version != "2.1.0" {
		t.Errorf("SARIF version should be 2.1.0, got %s", sarif.Version)
	}
}

func TestAIScanWithDepsAndOllamaStub(t *testing.T) {
	stub := startOllamaStub(t)

	// Full scan: deps + AI (no semgrep)
	out := runOK(t, "scan", testdataDir(),
		"--offline", "--skip-semgrep",
		"--provider", "ollama",
		"--ollama-url", stub.URL,
		"--ollama-model", "stub-model",
		"--format", "json", "--no-cache")

	var result struct {
		TotalPackages   int `json:"total_packages"`
		Vulnerabilities []struct {
			Source string `json:"source"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}

	// Should have dependency results
	if result.TotalPackages == 0 {
		t.Error("combined scan should still find packages")
	}

	// Should have a mix of sources
	sourceSet := make(map[string]bool)
	for _, v := range result.Vulnerabilities {
		sourceSet[v.Source] = true
	}
	if !sourceSet["ai-analysis"] {
		t.Errorf("missing AI finding from combined report, got sources %v", sourceSet)
	}
}

// ── 24. Config additional coverage ──────────────────────────────────────────

func TestConfigSetNVDKey(t *testing.T) {
	runOK(t, "config", "set", "nvd-key", "test-nvd-key-12345")
	out := runOK(t, "config", "get", "nvd-key")
	// config get masks sensitive values; check for masked suffix
	if strings.TrimSpace(out) != "****2345" {
		t.Errorf("config get nvd-key should return (masked) value ending in 2345, got: %s", out)
	}
	// Clean up
	runOK(t, "config", "set", "nvd-key", "")
}

func TestConfigSetGitHubToken(t *testing.T) {
	runOK(t, "config", "set", "github-token", "ghp_testtoken123")
	out := runOK(t, "config", "get", "github-token")
	// config get masks sensitive values; check for masked suffix
	if strings.TrimSpace(out) != "****n123" {
		t.Errorf("config get github-token should return (masked) value ending in n123, got: %s", out)
	}
	// Clean up
	runOK(t, "config", "set", "github-token", "")
}

func TestConfigSetOpenAIKey(t *testing.T) {
	runOK(t, "config", "set", "openai-key", "sk-test-key-abc")
	out := runOK(t, "config", "get", "openai-key")
	// config get masks sensitive values; check for masked suffix
	if strings.TrimSpace(out) != "****-abc" {
		t.Errorf("config get openai-key should return (masked) value ending in -abc, got: %s", out)
	}
	// Clean up
	runOK(t, "config", "set", "openai-key", "")
}

// ── 25. IaC output to file ──────────────────────────────────────────────────

func TestIaCScanOutputToFile(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "iac-results.json")
	runOK(t, "scan-iac", testdataDir(), "--format", "json", "--output", tmp)

	data, err := os.ReadFile(tmp)
	if err != nil {
		t.Fatalf("output file should exist: %v", err)
	}
	var result map[string]interface{}
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatalf("output file should contain valid JSON: %v", err)
	}
}
