//go:build integration

package integration

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/Calsoft-Pvt-Ltd/calvigil/pkg/report"
)

// Install the Go test executable under a tool's name. TestMain dispatches
// these invocations before running tests, without needing Docker or Python.
func installFixtureTool(t *testing.T, name string) {
	t.Helper()
	dir := filepath.Join(suiteDir, t.Name(), "tools")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	if err := os.Link(exe, filepath.Join(dir, name)); err != nil {
		t.Fatal(err)
	}
}

func runFixtureTool() int {
	args := os.Args[1:]
	switch strings.TrimSuffix(filepath.Base(os.Args[0]), ".exe") {
	case "syft":
		if slices.Equal(args, []string{"fixture:debian", "-o", "json", "--quiet"}) {
			fmt.Print(`{"distro":{"id":"debian","versionID":"10"},"source":{"metadata":{"architecture":"amd64"}},"artifacts":[{"name":"fixture-lib","type":"deb","version":"1:1.0-1+b1","metadata":{"architecture":"amd64","source":"fixture","sourceVersion":"1:1.0-1"}},{"name":"sample","type":"npm","version":"1.0.0"}]}`)
			return 0
		}
		if !slices.Equal(args, []string{"fixture:local", "-o", "json", "--quiet"}) {
			return 2
		}
		fmt.Print(`{"artifacts":[{"name":"sample","type":"npm","version":"1.2.3","locations":[{"path":"/app/package.json"}]}]}`)
		return 0
	case "semgrep":
		if !slices.Contains(args, "--json") || !slices.Contains(args, "--config") {
			return 2
		}
		fmt.Print(`{"results":[{"check_id":"fixture","path":"main.go","start":{"line":2},"end":{"line":2},"extra":{"message":"Fixture marker","severity":"ERROR","lines":"const marker = true"}}]}`)
		return 1 // Semgrep can return status 1 with valid findings.
	}
	return 2
}

func TestImageInventory(t *testing.T) {
	installFixtureTool(t, "syft")
	path := filepath.Join(t.TempDir(), "inventory.json")
	runOK(t, "scan-image", "fixture:local", "--offline", "--format", "json", "--output", path)
	result := decodeReport(t, readArtifact(t, path))
	if result.ProjectPath != "image:fixture:local" || len(result.Packages) != 1 || result.TotalPackages != 1 {
		t.Fatalf("unexpected inventory: %+v", result)
	}
	p := result.Packages[0]
	if p.PURL != "pkg:npm/sample@1.2.3" || p.FilePath != "/app/package.json" {
		t.Errorf("unexpected package: %+v", p)
	}
}

func TestSemgrepReport(t *testing.T) {
	installFixtureTool(t, "semgrep")
	project := t.TempDir()
	writeFixture(t, filepath.Join(project, "main.go"), "package main\nconst marker = true\n")
	config := filepath.Join(t.TempDir(), "rules.yaml")
	writeFixture(t, config, "rules: []\n")
	out := runOK(t, "scan", project, "--skip-deps", "--skip-ai", "--offline", "--semgrep-rules", config, "--format", "json")
	result := decodeReport(t, []byte(out))
	if len(result.Vulnerabilities) != 1 {
		t.Fatalf("expected Semgrep result, got errors %v", result.Errors)
	}
	v := result.Vulnerabilities[0]
	if v.ID != "SG-fixture" || v.Source != report.SourceSemgrep || v.Severity != report.SeverityHigh {
		t.Errorf("unexpected Semgrep finding: %+v", v)
	}
}

func TestImageOSInventory(t *testing.T) {
	installFixtureTool(t, "syft")
	out := runOK(t, "scan-image", "fixture:debian", "--offline", "--os-scan", "--recommend-fixes", "--prioritize", "--environment", "production", "-f", "json")
	r := decodeReport(t, []byte(out))
	info := r.ImageOS
	if info == nil || info.Coverage != "inventory_only" || info.Lifecycle != "end_of_life" || info.Recommendation == "" || info.OSPackages != 1 || info.ApplicationPackages != 1 || len(r.Errors) == 0 || r.Packages[0].Origin != "fixture" || r.Prioritization.Environment != "production" {
		t.Fatal(out)
	}
	out = runOK(t, "scan-image", "fixture:local", "--offline", "--recommend-fixes")
	if !strings.Contains(out, "unsupported") || strings.Contains(out, "No vulnerabilities found") {
		t.Fatal(out)
	}
}

func TestCooldownCLI(t *testing.T) {
	project := t.TempDir()
	writeFixture(t, filepath.Join(project, "package-lock.json"), `{"packages":{"node_modules/sample":{"version":"1.2.3"}}}`)
	writeFixture(t, filepath.Join(project, "requirements.txt"), "example==2.0\n")
	base := []string{"scan", project, "--skip-deps", "--skip-ai", "--skip-semgrep", "--offline", "--minimum-package-age", "72h", "--format", "json"}
	out := runOK(t, base...)
	result := decodeReport(t, []byte(out))
	if result.Cooldown == nil || result.Cooldown.Decision != "warn" || result.Cooldown.Unknown != 2 || !result.Cooldown.Pass {
		t.Fatal(out)
	}
	for _, mode := range []string{"require-approval", "block"} {
		path := filepath.Join(t.TempDir(), "gate.json")
		_, stderr, err := run(t, append(base, "--package-age-policy", mode, "--output", path)...)
		if err == nil || !strings.Contains(stderr, "dependency cooldown") {
			t.Fatalf("expected failed policy %s %v", stderr, err)
		}
		report := decodeReport(t, readArtifact(t, path))
		if report.Cooldown.Pass {
			t.Fatal(report.Cooldown)
		}
	}
	approvals := filepath.Join(t.TempDir(), "exceptions.json")
	writeFixture(t, approvals, `[{"ecosystem":"npm","name":"sample","version":"1.2.3","expires_at":"2099-01-01T00:00:00Z","owner":"test","justification":"fixture"},{"ecosystem":"PyPI","name":"example","version":"2.0","expires_at":"2099-01-01T00:00:00Z","owner":"test","justification":"fixture"}]`)
	out = runOK(t, append(base, "--package-age-policy", "require-approval", "--package-age-exceptions", approvals)...)
	if decodeReport(t, []byte(out)).Cooldown.Excepted != 2 {
		t.Fatal(out)
	}
}

func TestPriorityCLI(t *testing.T) {
	installFixtureTool(t, "semgrep")
	project := t.TempDir()
	writeFixture(t, filepath.Join(project, "main.go"), "package main\nconst marker = true\n")
	config := filepath.Join(t.TempDir(), "rules.yaml")
	writeFixture(t, config, "rules: []\n")
	base := []string{"scan", project, "--skip-deps", "--skip-ai", "--offline", "--semgrep-rules", config, "--prioritize", "--environment", "production", "-f", "json"}
	out := runOK(t, base...)
	result := decodeReport(t, []byte(out))
	if result.Prioritization == nil || result.Prioritization.Highest != "high" || result.Vulnerabilities[0].Priority != "high" || result.Vulnerabilities[0].Risk == nil {
		t.Fatal(out)
	}
	path := filepath.Join(t.TempDir(), "gate.json")
	_, stderr, err := run(t, append(base, "--severity", "critical", "--fail-on-priority", "high", "-o", path)...)
	if err == nil || !strings.Contains(stderr, "priority policy failed") {
		t.Fatalf("%s %v", stderr, err)
	}
	filtered := readArtifact(t, path)
	if !strings.Contains(string(filtered), `"pass": false`) || !strings.Contains(string(filtered), `"vulnerabilities": []`) {
		t.Fatal(string(filtered))
	}
	out = runOK(t, "scan-binary", binaryPath, "--offline", "--prioritize", "--environment", "production", "-f", "json")
	if decodeReport(t, []byte(out)).Prioritization.Environment != "production" {
		t.Fatal("binary priority missing")
	}
}

func TestRejectUnsafePolicyOptions(t *testing.T) {
	for _, args := range [][]string{{"scan", "--minimum-package-age", "-1h"}, {"scan", "--package-age-policy", "block"}, {"scan-binary", binaryPath, "--fail-on-priority", "critical"}, {"scan-image", "fixture:local", "--prioritize", "--environment", "oops"}} {
		if _, _, err := run(t, args...); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
}
