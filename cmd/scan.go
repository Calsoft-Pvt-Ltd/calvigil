package cmd

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/Calsoft-Pvt-Ltd/calvigil/internal/models"
	"github.com/Calsoft-Pvt-Ltd/calvigil/internal/scanner"
	"github.com/spf13/cobra"
)

var scanOpts models.ScanOptions

var scanCmd = &cobra.Command{
	Use:   "scan [path]",
	Short: "Scan a project for security vulnerabilities",
	Long: `Scan a project directory for security vulnerabilities.

This command performs two types of analysis:
  - Dependency scanning: checks your lock files against CVE databases (OSV, NVD, GitHub Advisory)
  - Package inventory enrichment: resolves missing dependency licenses from package registries
  - AI code analysis: uses OpenAI GPT-4 or a local Ollama model to detect OWASP Top 10 patterns

Use --provider to choose the AI backend: openai, ollama, lmstudio, or auto (default).
In auto mode the scanner picks Ollama when it is reachable, then LM Studio, otherwise OpenAI.

Use --skip-ai to run dependency scanning only (no API key required).
Use --skip-deps to run AI analysis only.
Use --offline to parse local inventories without network calls to vulnerability or package registries.
Use --supply-chain-guard to flag suspicious dependency drift, package metadata, and install-time behavior.`,
	Example: `  # Scan current directory
  calvigil scan

  # Scan a specific project
  calvigil scan /path/to/project

  # Output as JSON
  calvigil scan --format json

  # Output as SARIF
  calvigil scan --format sarif --output results.sarif

  # Dependencies only (no OpenAI key needed)
  calvigil scan --skip-ai

  # Local inventory/reporting only (no network calls)
  calvigil scan --offline --skip-ai --skip-semgrep --format json

  # Supply-chain attack guardrail checks
  calvigil scan --supply-chain-guard --verify-integrity --format json

  # Only report high and critical vulnerabilities
  calvigil scan --severity high

  # Use local Ollama model
  calvigil scan --provider ollama --ollama-model llama3

  # Use a remote Ollama server
  calvigil scan --provider ollama --ollama-url http://gpu-server:11434 --ollama-model codellama

  # Use LM Studio
  calvigil scan --provider lmstudio --lmstudio-model lmstudio-community/Meta-Llama-3-8B-Instruct-GGUF`,
	Args: cobra.MaximumNArgs(1),
	RunE: runScan,
}

func init() {
	rootCmd.AddCommand(scanCmd)
	priorityFlags(scanCmd, &scanOpts.Priority)
	scanCmd.Flags().DurationVar(&scanOpts.Cooldown.Minimum, "minimum-package-age", 0, "minimum npm/PyPI release age (e.g. 72h, disabled by default)")
	scanCmd.Flags().StringVar(&scanOpts.Cooldown.Policy, "package-age-policy", "warn", "cooldown policy (warn, require-approval, block)")
	scanCmd.Flags().StringVar(&scanOpts.Cooldown.Exceptions, "package-age-exceptions", "", "trusted JSON file of approved, expiring release exceptions")

	scanCmd.Flags().StringVarP(&scanOpts.Format, "format", "f", "table", "output format: table, json, sarif, cyclonedx, openvex, spdx, html, pdf")
	scanCmd.Flags().StringVarP(&scanOpts.OutputFile, "output", "o", "", "write output to file (default: stdout)")
	scanCmd.Flags().StringVarP((*string)(&scanOpts.SeverityFilter), "severity", "s", "", "minimum severity to report: critical, high, medium, low")
	scanCmd.Flags().BoolVar(&scanOpts.SkipAI, "skip-ai", false, "skip AI-powered code analysis")
	scanCmd.Flags().BoolVar(&scanOpts.SkipDeps, "skip-deps", false, "skip dependency vulnerability scanning")
	scanCmd.Flags().BoolVar(&scanOpts.SkipSemgrep, "skip-semgrep", false, "skip Semgrep SAST analysis")
	scanCmd.Flags().StringVar(&scanOpts.SemgrepRules, "semgrep-rules", "", "path to custom Semgrep rule YAML file or directory")
	scanCmd.Flags().StringVar(&scanOpts.PatternRules, "pattern-rules", "", "path to custom regex pattern rule YAML file or directory")
	scanCmd.Flags().BoolVar(&scanOpts.DisableBuiltinPatterns, "disable-builtin-patterns", false, "run only custom regex pattern rules from --pattern-rules")
	scanCmd.Flags().BoolVar(&scanOpts.TrustProjectRules, "trust-project-rules", false, "load Semgrep rules from .semgrep/ and .semgrep.yml inside the scanned project (disabled by default — only enable for trusted code)")
	scanCmd.Flags().StringVar(&scanOpts.AIProvider, "provider", "auto", "AI provider: openai, ollama, lmstudio, or auto")
	scanCmd.Flags().StringVar(&scanOpts.OllamaURL, "ollama-url", "", "Ollama server URL (default: http://localhost:11434)")
	scanCmd.Flags().StringVar(&scanOpts.OllamaModel, "ollama-model", "", "Ollama model name (e.g. llama3, codellama, mistral)")
	scanCmd.Flags().StringVar(&scanOpts.LMStudioURL, "lmstudio-url", "", "LM Studio server URL (default: http://localhost:1234)")
	scanCmd.Flags().StringVar(&scanOpts.LMStudioModel, "lmstudio-model", "", "LM Studio model name")
	scanCmd.Flags().BoolVar(&scanOpts.CheckLicenses, "check-licenses", false, "enable license compliance checking")
	scanCmd.Flags().BoolVar(&scanOpts.VerifyIntegrity, "verify-integrity", false, "verify lockfile integrity hashes against registries")
	scanCmd.Flags().BoolVar(&scanOpts.SupplyChainGuard, "supply-chain-guard", false, "enable supply-chain trust drift, package metadata, and install-time behavior checks")
	scanCmd.Flags().BoolVar(&scanOpts.NoCache, "no-cache", false, "disable vulnerability response caching")
	scanCmd.Flags().StringVar(&scanOpts.CacheTTL, "cache-ttl", "24h", "cache TTL duration (e.g. 24h, 1h, 30m)")
	scanCmd.Flags().BoolVar(&scanOpts.SkipTests, "skip-tests", false, "skip test files and test directories")
	scanCmd.Flags().BoolVar(&scanOpts.Offline, "offline", false, "avoid network calls; parse local inventory and run local checks only")
}

func runScan(cmd *cobra.Command, args []string) error {
	if cmd.Flags().Changed("minimum-package-age") && scanOpts.Cooldown.Minimum <= 0 {
		return fmt.Errorf("--minimum-package-age must be positive")
	}
	// Determine scan path
	if len(args) > 0 {
		scanOpts.Path = args[0]
	} else {
		cwd, err := os.Getwd()
		if err != nil {
			return fmt.Errorf("cannot determine current directory: %w", err)
		}
		scanOpts.Path = cwd
	}

	// Resolve to absolute path
	absPath, err := filepath.Abs(scanOpts.Path)
	if err != nil {
		return fmt.Errorf("cannot resolve path: %w", err)
	}
	scanOpts.Path = absPath
	scanOpts.Verbose = verbose

	// Normalise severity filter to uppercase so Rank() works correctly.
	if scanOpts.SeverityFilter != "" {
		scanOpts.SeverityFilter = models.ParseSeverity(string(scanOpts.SeverityFilter))
	}

	// Validate path exists
	info, err := os.Stat(absPath)
	if err != nil {
		return fmt.Errorf("path does not exist: %s", absPath)
	}
	if !info.IsDir() {
		return fmt.Errorf("path is not a directory: %s", absPath)
	}

	// Run the scanner
	s, err := scanner.New(scanOpts)
	if err != nil {
		return err
	}

	return s.Run(cmd.Context())
}
