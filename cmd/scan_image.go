package cmd

import (
	"fmt"
	"strings"
	"time"

	"github.com/Calsoft-Pvt-Ltd/calvigil/internal/config"
	imgscanner "github.com/Calsoft-Pvt-Ltd/calvigil/internal/image"
	"github.com/Calsoft-Pvt-Ltd/calvigil/internal/matcher"
	"github.com/Calsoft-Pvt-Ltd/calvigil/internal/models"
	"github.com/Calsoft-Pvt-Ltd/calvigil/internal/reporter"
	"github.com/spf13/cobra"
)

var imageOpts struct {
	priority       models.PriorityOptions
	format         string
	outputFile     string
	severity       string
	offline        bool
	osScan         bool
	recommendFixes bool
}

var scanImageCmd = &cobra.Command{
	Use:   "scan-image <image>",
	Short: "Scan a container image for vulnerabilities",
	Long: `Scan a container image for security vulnerabilities.

This command uses syft to extract an SBOM from the image and then queries
vulnerability databases (OSV, NVD, GitHub Advisory) for known CVEs. NVD also
runs after matching for exact CVE CVSS enrichment.

Requires: syft (https://github.com/anchore/syft)

The image argument can be:
  - A Docker/OCI image reference: nginx:latest, ubuntu:22.04
  - A local archive: docker-archive:image.tar
  - A directory:      dir:/path/to/rootfs

Use --os-scan for Debian, Ubuntu and Alpine source package advisories and
release lifecycle checks. --recommend-fixes enables these checks and adds
base image guidance. --offline skips vulnerability database calls. Syft may
still need registry access to retrieve the image.`,
	Example: `  # Scan a Docker image
  calvigil scan-image nginx:latest

  # Check distribution fixes and base image support
  calvigil scan-image myapp:1.0 --os-scan --recommend-fixes

  # Scan with JSON output
  calvigil scan-image python:3.12-slim --format json

  # Scan and write SARIF report
  calvigil scan-image node:20 --format sarif --output results.sarif

  # Only report high and critical
  calvigil scan-image alpine:3.18 --severity high

  # Extract image package inventory only
  calvigil scan-image alpine:3.18 --offline --format json`,
	Args: cobra.ExactArgs(1),
	RunE: runScanImage,
}

func init() {
	rootCmd.AddCommand(scanImageCmd)
	priorityFlags(scanImageCmd, &imageOpts.priority)

	scanImageCmd.Flags().StringVarP(&imageOpts.format, "format", "f", "table", "output format: table, json, sarif, cyclonedx, openvex, html, pdf")
	scanImageCmd.Flags().StringVarP(&imageOpts.outputFile, "output", "o", "", "write output to file (default: stdout)")
	scanImageCmd.Flags().StringVarP(&imageOpts.severity, "severity", "s", "", "minimum severity to report: critical, high, medium, low")
	scanImageCmd.Flags().BoolVar(&imageOpts.offline, "offline", false, "extract image package inventory without vulnerability database calls")
	scanImageCmd.Flags().BoolVar(&imageOpts.osScan, "os-scan", false, "check OS lifecycle and distribution-specific advisories")
	scanImageCmd.Flags().BoolVar(&imageOpts.recommendFixes, "recommend-fixes", false, "recommend base image updates when supported by evidence (implies --os-scan)")
}

func runScanImage(cmd *cobra.Command, args []string) error {
	if err := matcher.ValidatePriority(imageOpts.priority); err != nil {
		return err
	}
	imageRef := args[0]

	if !imgscanner.SyftAvailable() {
		return fmt.Errorf("syft is not installed; install it from https://github.com/anchore/syft\n\n  brew install syft          # macOS\n  Linux: verify a release from https://github.com/anchore/syft/releases")
	}

	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("failed to load config: %w", err)
	}

	var matchers []matcher.Matcher
	var distro imgscanner.DistributionMatcher
	if !imageOpts.offline {
		osv := matcher.NewOSVMatcher()
		distro = osv
		matchers = []matcher.Matcher{
			osv,
			matcher.NewNVDMatcher(cfg.NVDKey),
		}
		if cfg.GitHubToken != "" {
			matchers = append(matchers, matcher.NewGitHubAdvisoryMatcher(cfg.GitHubToken))
		}
	}

	s := imgscanner.NewScanner(imageRef, verbose, matchers)
	if imageOpts.osScan || imageOpts.recommendFixes {
		s.EnableOSScan(distro, imageOpts.recommendFixes)
	}
	result, err := s.Scan(cmd.Context())
	if err != nil {
		return err
	}
	if !imageOpts.offline {
		enrichDependencyCVSS(cmd.Context(), cfg, result.Vulnerabilities, verbose)
	}

	if err := matcher.Prioritize(cmd.Context(), result, imageOpts.priority, imageOpts.offline); err != nil {
		return err
	}
	result.Duration = time.Since(result.ScannedAt)
	// Filter by severity (shared helper keeps validation consistent across commands)
	if imageOpts.severity != "" {
		result.Vulnerabilities = filterVulnsBySeverity(result.Vulnerabilities,
			models.Severity(strings.ToUpper(imageOpts.severity)))
	}

	return writeReport(reporter.ForFormat(imageOpts.format), result, imageOpts.outputFile)
}
