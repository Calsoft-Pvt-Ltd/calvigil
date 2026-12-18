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
