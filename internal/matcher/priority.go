package matcher

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Calsoft-Pvt-Ltd/calvigil/internal/feeds"
	"github.com/Calsoft-Pvt-Ltd/calvigil/internal/models"
)

var validCVE = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,16}$`)

// ValidatePriority rejects unknown environments and thresholds before network work.
func ValidatePriority(o models.PriorityOptions) error {
	if !o.Enabled && (o.FailOn != "" || (o.Environment != "" && o.Environment != "unknown")) {
		return fmt.Errorf("--environment and --fail-on-priority require --prioritize")
	}
	switch o.Environment {
	case "", "unknown", "development", "staging", "production":
	default:
		return fmt.Errorf("invalid --environment (use development, staging, production or unknown)")
	}
	switch o.FailOn {
	case "", "critical", "high", "medium", "low":
		return nil
	}
	return fmt.Errorf("invalid --fail-on-priority (use critical, high, medium or low)")
}

// Prioritize applies one policy to all scan types before any display filters.
// The raw severity, CVSS score and finding identity remain unchanged.
func Prioritize(ctx context.Context, result *models.ScanResult, o models.PriorityOptions, offline bool) error {
	return prioritize(ctx, feeds.Client(), result, o, offline, time.Now().UTC())
}

type prediction struct {
	score float64
	date  time.Time
}

func prioritize(ctx context.Context, client *http.Client, result *models.ScanResult, o models.PriorityOptions, offline bool, now time.Time) error {
	if err := ValidatePriority(o); err != nil {
		return err
	}
	if !o.Enabled {
		return nil
	}
	if o.Environment == "" {
		o.Environment = "unknown"
	}
	findings := result.Vulnerabilities
	policy := &models.Prioritization{Environment: o.Environment, FailOn: o.FailOn, Pass: true, Evaluated: len(findings)}
	result.Prioritization = policy
	seen := map[string]bool{}
	var ids []string
	for _, v := range findings {
		for _, id := range cveIDsForVulnerability(v) {
			if validCVE.MatchString(id) && !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
	}
	var kevDate time.Time
	var forecasts map[string]prediction
	if !offline && len(ids) > 0 {
		feedCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		k := &KEVEnricher{client: client, baseURL: kevDefaultURL}
		date, err := k.enrich(feedCtx, findings)
		if err != nil {
			result.Errors = append(result.Errors, "CISA KEV unavailable. Verify exploitation status.")
		} else {
			kevDate = date
		}
		forecasts = fetchEPSS(feedCtx, client, ids)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	for i := range findings {
		v := &findings[i]
		evidence := &models.RiskEvidence{KEVStatus: "no_cve", EPSSStatus: "no_cve"}
		v.Risk = evidence
		v.EPSSScore = nil
		for _, id := range cveIDsForVulnerability(*v) {
			if !validCVE.MatchString(id) {
				continue
			}
			if evidence.KEVStatus == "no_cve" {
				evidence.KEVStatus = "missing"
				evidence.EPSSStatus = "missing"
				if offline {
					evidence.KEVStatus = "offline"
					evidence.EPSSStatus = "offline"
				}
				if !kevDate.IsZero() {
					evidence.KEVDate = kevDate.UTC().Format(time.DateOnly)
					evidence.KEVStatus = freshness(now, kevDate, 7*24*time.Hour)
				}
			}
			p, ok := forecasts[id]
			if !ok {
				continue
			}
			state := freshness(now, p.date, 72*time.Hour)
			if state == "current" && (v.EPSSScore == nil || p.score > *v.EPSSScore) {
				v.EPSSScore = &p.score
				evidence.EPSSStatus = state
				evidence.EPSSDate = p.date.Format(time.DateOnly)
				evidence.EPSSCVE = id
			} else if state == "stale" && v.EPSSScore == nil {
				evidence.EPSSStatus = "stale"
				evidence.EPSSDate = p.date.Format(time.DateOnly)
				evidence.EPSSCVE = id
			}
		}
		rankFinding(v, o.Environment)
		if models.ParseSeverity(v.Priority).Rank() > models.ParseSeverity(policy.Highest).Rank() {
			policy.Highest = v.Priority
		}
	}
	if o.FailOn != "" && models.ParseSeverity(policy.Highest).Rank() >= models.ParseSeverity(o.FailOn).Rank() {
		policy.Pass = false
		result.Errors = append(result.Errors, fmt.Sprintf("Priority gate failed. Highest priority %s meets or exceeds %s before severity filtering.", policy.Highest, o.FailOn))
	}
	slices.SortStableFunc(findings, func(a, b models.Vulnerability) int {
		if a.Priority != b.Priority {
			return models.ParseSeverity(b.Priority).Rank() - models.ParseSeverity(a.Priority).Rank()
		}
		return b.Risk.Score - a.Risk.Score
	})
	return nil
}

func freshness(now, date time.Time, limit time.Duration) string {
	if date.IsZero() || date.After(now) {
		return "missing"
	}
	if now.Sub(date) > limit {
		return "stale"
	}
	return "current"
}

// FIRST accepts comma-separated CVEs. The ID grammar above and 50-ID batches
// keep each query below its 2000-character limit. Preserve successful batches.
func fetchEPSS(ctx context.Context, client *http.Client, ids []string) map[string]prediction {
	result := map[string]prediction{}
	for batch := range slices.Chunk(ids, 50) {
		if ctx.Err() != nil {
			break
		}
		var response struct {
			Data []struct{ CVE, EPSS, Date string }
		}
		endpoint := "https://api.first.org/data/v1/epss?cve=" + strings.Join(batch, ",")
		if err := feeds.Get(ctx, client, endpoint, 1<<20, &response); err != nil {
			continue
		}
		for _, item := range response.Data {
			score, err := strconv.ParseFloat(item.EPSS, 64)
			date, dateErr := time.Parse(time.DateOnly, item.Date)
			if !slices.Contains(batch, item.CVE) || err != nil || dateErr != nil || score < 0 || score > 1 || math.IsNaN(score) {
				continue
			}
			result[item.CVE] = prediction{score, date}
		}
	}
	return result
}

// Labels mirror Enterprise remediation.priorityForFinding. Context changes
// ordering within a band without silently weakening the portal's priority.
func rankFinding(v *models.Vulnerability, env string) {
	r := v.Risk
	highEPSS := v.EPSSScore != nil && *v.EPSSScore >= 0.7
	switch {
	case v.KnownExploited || v.Severity == models.SeverityCritical:
		v.Priority = "critical"
	case highEPSS || v.Severity == models.SeverityHigh:
		v.Priority = "high"
	case v.Severity == models.SeverityLow:
		v.Priority = "low"
	default:
		v.Priority = "medium"
	}
	score := 45
	switch v.Severity {
	case models.SeverityCritical:
		score = 92
	case models.SeverityHigh:
		score = 78
	case models.SeverityMedium:
		score = 52
	case models.SeverityLow:
		score = 24
	}
	cvss := "unavailable"
	if v.Score > 0 {
		cvss = fmt.Sprintf("%.1f", v.Score)
		score = max(score, int(math.Round(v.Score*10)))
	}
	r.Factors = append(r.Factors, "Severity "+string(v.Severity), "CVSS "+cvss)
	kev := "KEV " + r.KEVStatus
	if v.KnownExploited {
		score += 8
		kev += " (listed)"
	} else if r.KEVStatus == "current" {
		kev += " (unlisted)"
	}
	epss := "EPSS " + r.EPSSStatus
	if v.EPSSScore != nil {
		epss += fmt.Sprintf(" %.3f", *v.EPSSScore)
	}
	if highEPSS {
		score += 5
	}
	reach := "reachability unknown"
	if strings.HasPrefix(v.Reachable, "direct") || strings.HasPrefix(v.Reachable, "imported") || v.Reachable == "reachable" {
		reach = "source reference detected"
		score += 4
	}
	scope := "scope unknown"
	if v.Package.Kind == "os" {
		scope = "OS package"
	} else if v.Package.Indirect {
		scope = "transitive"
	} else if v.Package.Name != "" && v.Package.Kind != "application" {
		scope = "direct"
		score += 2
	}
	if env == "production" {
		score += 4
	} else if env == "staging" {
		score++
	}
	r.Action = "Review exposure and apply mitigations while awaiting a fix."
	if v.FixedIn != "" {
		r.Factors = append(r.Factors, "fix available")
		score += 2
		r.Action = "Upgrade to " + v.FixedIn + " and rescan."
	} else if v.Package.Name == "" {
		r.Action = "Review the affected code and verify the correction."
	}
	r.Factors = append(r.Factors, kev, epss, reach, scope, "environment "+env)
	r.Score = min(score, 100)
}
