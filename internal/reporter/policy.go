package reporter

import (
	"fmt"
	"strings"
	"time"

	"github.com/Calsoft-Pvt-Ltd/calvigil/internal/models"
)

func policySummary(result *models.ScanResult) string {
	var lines []string
	if c := result.Cooldown; c != nil {
		lines = append(lines, fmt.Sprintf("Dependency cooldown %s · %s · %d releases · %d too new · %d unknown · %d exceptions", c.Minimum, c.Decision, len(c.Checks), c.TooNew, c.Unknown, c.Excepted))
		if c.CoverageGap != "" {
			lines = append(lines, c.CoverageGap)
		}
	}
	if p := result.Prioritization; p != nil {
		line := fmt.Sprintf("Priority in %s · %d evaluated", p.Environment, p.Evaluated)
		if p.Highest != "" {
			line += " · highest " + p.Highest
		}
		if p.FailOn != "" {
			line += fmt.Sprintf(" · threshold %s · pass=%t", p.FailOn, p.Pass)
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, ". ")
}

func policyReview(result *models.ScanResult) bool {
	if c := result.Cooldown; c != nil && c.Decision != "allow" {
		return true
	}
	p := result.Prioritization
	return p != nil && (p.Highest == "high" || p.Highest == "critical")
}

func policyEvidence(result *models.ScanResult, limit int) []string {
	const omitted = "Additional policy evidence omitted. Export JSON for the complete list."
	var lines []string
	if c := result.Cooldown; c != nil {
		for _, check := range c.Checks {
			if check.Status == "eligible" {
				continue
			}
			if limit > 0 && len(lines) >= limit {
				return append(lines, omitted)
			}
			line := fmt.Sprintf("%s %s@%s · %s. %s", check.Package.Ecosystem, check.Package.Name, check.Package.Version, check.Status, check.Reason)
			if check.EligibleAt != nil {
				line += " Eligible " + check.EligibleAt.UTC().Format(time.RFC3339)
			}
			if e := check.Exception; e != nil {
				state := "Exception expires"
				if !result.ScannedAt.Before(e.ExpiresAt) {
					state = "Exception expired"
				}
				line += fmt.Sprintf(" %s %s · %s · %s", state, e.ExpiresAt.UTC().Format(time.RFC3339), e.Owner, e.Justification)
			}
			lines = append(lines, line)
		}
	}
	for _, v := range result.Vulnerabilities {
		if v.Risk == nil {
			continue
		}
		if limit > 0 && len(lines) >= limit {
			return append(lines, omitted)
		}
		label := v.ID
		if v.Package.Name != "" {
			label += " " + v.Package.Name + "@" + v.Package.Version
		}
		lines = append(lines, fmt.Sprintf("%s · %s (%d/100) · %s. %s", label, v.Priority, v.Risk.Score, strings.Join(v.Risk.Factors, ", "), v.Risk.Action))
	}
	return lines
}
