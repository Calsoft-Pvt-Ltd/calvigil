package image

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Calsoft-Pvt-Ltd/calvigil/internal/models"
)

// DistributionMatcher receives only native packages for one release. Generic
// application matchers cannot account for distribution backports.
type DistributionMatcher interface {
	MatchDistribution(context.Context, string, []models.Package) ([]models.Vulnerability, error)
}

// EnableOSScan enables release-aware matching. A nil matcher means inventory only.
func (s *Scanner) EnableOSScan(m DistributionMatcher, recommend bool) {
	s.osScan = true
	s.distribution = m
	s.recommend = recommend
}

type distribution struct {
	format      models.Ecosystem
	prefix      string
	target      string
	supportEnds map[string]string
}

// Snapshot 2026-12-18. Keep dates and suggested series together. Dates are
// inclusive UTC, using month end when the vendor only specifies a month.
// See docs/commands/scan-image.md for sources and the support policy.
var distributions = map[string]distribution{
	"debian": {models.EcosystemDEB, "Debian:", "13", map[string]string{
		"9": "2022-06-30", "10": "2024-06-30", "11": "2026-08-31", "12": "2028-06-30", "13": "2030-06-30",
	}},
	"ubuntu": {models.EcosystemDEB, "Ubuntu:", "26.04", map[string]string{
		"16.04": "2021-04-30", "18.04": "2023-05-31", "20.04": "2025-05-31", "20.10": "2021-07-31",
		"21.04": "2022-01-31", "21.10": "2022-07-31", "22.04": "2027-05-31", "22.10": "2023-07-31",
		"23.04": "2024-01-31", "23.10": "2024-07-31", "24.04": "2029-05-31", "24.10": "2025-07-31",
		"25.04": "2026-01-31", "25.10": "2026-07-31", "26.04": "2031-05-31", "26.10": "2027-07-31",
	}},
	"alpine": {models.EcosystemAPK, "Alpine:v", "3.25", map[string]string{
		"3.16": "2024-05-23", "3.17": "2024-11-22", "3.18": "2025-05-09", "3.19": "2025-11-01",
		"3.20": "2026-04-01", "3.21": "2026-11-01", "3.22": "2027-05-01", "3.23": "2027-11-01",
		"3.24": "2028-06-01", "3.25": "2028-11-01",
	}},
}

var numericRelease = regexp.MustCompile("^[0-9]+([.][0-9]+){0,2}$")

func (d distribution) identify(info *models.ImageOS, today string, recommend bool) {
	info.Lifecycle = "unknown"
	version := strings.TrimPrefix(info.Release, "v")
	if !numericRelease.MatchString(version) {
		return
	}
	parts := strings.Split(version, ".")
	series := parts[0]
	if info.Distribution != "debian" {
		if len(parts) < 2 {
			return
		}
		series += "." + parts[1]
	}
	info.SupportEnd = d.supportEnds[series]
	if info.SupportEnd == "" {
		return
	}
	info.Ecosystem = d.prefix + series
	if info.Distribution == "ubuntu" {
		// Ubuntu LTS releases in this table ship in April of even years.
		year, _ := strconv.Atoi(parts[0])
		if year%2 == 0 && parts[1] == "04" {
			info.Ecosystem += ":LTS"
		}
	}
	info.Lifecycle = "supported"
	if today > info.SupportEnd {
		info.Lifecycle = "end_of_life"
		if recommend && today <= d.supportEnds[d.target] {
			info.Recommendation = fmt.Sprintf("Migrate to a base built on %s %s, then rebuild and rescan.", info.Distribution, d.target)
		}
	}
}

// scanOS returns only application packages to the ordinary matcher pipeline.
func (s *Scanner) scanOS(ctx context.Context, inv *inventory, result *models.ScanResult) ([]models.Package, error) {
	id := strings.ToLower(inv.distro.ID)
	if id == "" {
		id = strings.ToLower(inv.distro.Name)
	}
	if id == "" {
		id = "unknown"
	}
	info := &models.ImageOS{Distribution: id, Release: inv.distro.VersionID, Architecture: inv.source.Metadata.Architecture}
	result.ImageOS = info
	distro := distributions[id]
	distro.identify(info, result.ScannedAt.UTC().Format(time.DateOnly), s.recommend)
	var native, apps []models.Package
	var arch string
	for _, p := range inv.packages {
		if p.Kind != "os" {
			apps = append(apps, p)
			continue
		}
		info.OSPackages++
		if p.Architecture != "" && p.Architecture != "all" && p.Architecture != "noarch" {
			if arch == "" {
				arch = p.Architecture
			} else if arch != p.Architecture {
				arch = "mixed"
			}
		}
		if p.Ecosystem == distro.format {
			native = append(native, p)
		}
	}
	if info.Architecture == "" {
		info.Architecture = arch
	}
	info.ApplicationPackages = len(apps)
	if info.Lifecycle == "end_of_life" {
		result.Errors = append(result.Errors, fmt.Sprintf("%s %s reached end of life on %s. Advisory coverage may be incomplete.", id, info.Release, info.SupportEnd))
	}
	switch {
	case info.Ecosystem == "":
		info.Coverage = "unsupported"
		result.Errors = append(result.Errors, "Unsupported or unknown distribution or release. OS advisories were not checked.")
	case info.OSPackages == 0:
		info.Coverage = "no_packages"
		result.Errors = append(result.Errors, "No OS packages were inventoried. OS advisories were not checked.")
	case s.distribution == nil:
		info.Coverage = "inventory_only"
		result.Errors = append(result.Errors, "Offline inventory only. Vulnerability databases were not queried.")
	default:
		if len(native) > 0 {
			findings, err := s.distribution.MatchDistribution(ctx, info.Ecosystem, native)
			if err != nil {
				return nil, err
			}
			result.Vulnerabilities = append(result.Vulnerabilities, findings...)
			info.CheckedPackages = len(native)
			if s.recommend && info.Lifecycle == "supported" {
				for _, v := range findings {
					if v.FixedIn != "" {
						info.Recommendation = fmt.Sprintf("Refresh the %s %s base, rebuild with the listed vendor fixes and verify installed revisions by rescanning.", id, info.Release)
						break
					}
				}
			}
		}
		info.Coverage = "checked"
		if info.CheckedPackages != info.OSPackages {
			info.Coverage = "partial"
			result.Errors = append(result.Errors, "Some OS packages use a different package format from the detected distribution and were not checked.")
		}
	}
	return apps, nil
}
