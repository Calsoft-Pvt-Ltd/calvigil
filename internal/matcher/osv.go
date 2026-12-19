package matcher

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Calsoft-Pvt-Ltd/calvigil/internal/feeds"
	"github.com/Calsoft-Pvt-Ltd/calvigil/internal/models"
)

const osvBatchURL = "https://api.osv.dev/v1/querybatch"

// OSVMatcher queries the OSV.dev vulnerability database.
type OSVMatcher struct {
	client *http.Client
}

// NewOSVMatcher creates a new OSV matcher.
func NewOSVMatcher() *OSVMatcher {
	return &OSVMatcher{
		client: sharedHTTPClient,
	}
}

func (m *OSVMatcher) Name() string { return "osv" }

// osvBatchRequest is the batch query format for OSV API.
type osvBatchRequest struct {
	Queries []osvQuery `json:"queries"`
}

type osvQuery struct {
	Package osvPackage `json:"package"`
	Version string     `json:"version"`
}

type osvPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type osvBatchResponse struct {
	Results []osvQueryResult `json:"results"`
}

type osvQueryResult struct {
	NextPageToken string    `json:"next_page_token,omitempty"`
	Vulns         []osvVuln `json:"vulns"`
}

// A null result would otherwise be indistinguishable from an empty list of
// advisories for a successfully queried package.
func (r *osvQueryResult) UnmarshalJSON(data []byte) error {
	if bytes.Equal(data, []byte("null")) {
		return fmt.Errorf("null OSV query result")
	}
	type result osvQueryResult
	return json.Unmarshal(data, (*result)(r))
}

type osvVuln struct {
	Withdrawn        *time.Time             `json:"withdrawn,omitempty"`
	ID               string                 `json:"id"`
	Summary          string                 `json:"summary"`
	Details          string                 `json:"details"`
	Aliases          []string               `json:"aliases"`
	Severity         []osvSeverity          `json:"severity"`
	Affected         []osvAffected          `json:"affected"`
	References       []osvReference         `json:"references"`
	Published        time.Time              `json:"published"`
	DatabaseSpecific map[string]interface{} `json:"database_specific"`
}

type osvSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type osvAffected struct {
	Versions   []string      `json:"versions,omitempty"`
	Package    osvPackage    `json:"package"`
	Ranges     []osvRange    `json:"ranges"`
	Severities []osvSeverity `json:"severity"`
}

type osvRange struct {
	Type   string     `json:"type"`
	Events []osvEvent `json:"events"`
}

type osvEvent struct {
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
}

type osvReference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

// ecosystemMap converts our internal ecosystem names to OSV API names.
var ecosystemMap = map[models.Ecosystem]string{
	models.EcosystemGo:      "Go",
	models.EcosystemPyPI:    "PyPI",
	models.EcosystemNpm:     "npm",
	models.EcosystemMaven:   "Maven",
	models.EcosystemCrates:  "crates.io",
	models.EcosystemRubyGem: "RubyGems",
	models.EcosystemPHP:     "Packagist",
	models.EcosystemConan:   "ConanCenter",
}

func (m *OSVMatcher) Match(ctx context.Context, packages []models.Package) ([]models.Vulnerability, error) {
	if len(packages) == 0 {
		return nil, nil
	}

	// Build batch request — process in chunks of 1000 (OSV limit)
	var allVulns []models.Vulnerability
	chunkSize := 1000

	for i := 0; i < len(packages); i += chunkSize {
		end := i + chunkSize
		if end > len(packages) {
			end = len(packages)
		}
		chunk := packages[i:end]

		vulns, err := m.queryBatch(ctx, chunk)
		if err != nil {
			return allVulns, err
		}
		allVulns = append(allVulns, vulns...)
	}

	return allVulns, nil
}

func (m *OSVMatcher) queryBatch(ctx context.Context, packages []models.Package) ([]models.Vulnerability, error) {
	batchReq := osvBatchRequest{
		Queries: make([]osvQuery, len(packages)),
	}

	for i, pkg := range packages {
		eco := ecosystemMap[pkg.Ecosystem]
		if eco == "" {
			eco = string(pkg.Ecosystem)
		}
		batchReq.Queries[i] = osvQuery{
			Package: osvPackage{
				Name:      pkg.Name,
				Ecosystem: eco,
			},
			Version: pkg.Version,
		}
	}

	batchResp, err := m.lookupBatch(ctx, batchReq)
	if err != nil {
		return nil, err
	}

	// The batch endpoint only returns vuln IDs. We need to fetch full details
	// for each matched vulnerability individually.
	// First pass: collect unique vuln IDs we need to fetch and their associated packages.
	type vulnPkg struct {
		batchVuln osvVuln
		pkg       models.Package
	}
	seen := make(map[string]bool)
	var toFetch []vulnPkg

	for i, result := range batchResp.Results {
		if i >= len(packages) {
			break
		}
		pkg := packages[i]

		if pkg.Name == "" || pkg.Name == "\"" || len(pkg.Name) < 2 {
			continue
		}

		for _, batchVuln := range result.Vulns {
			vulnKey := batchVuln.ID + "|" + pkg.Name
			if seen[vulnKey] {
				continue
			}
			seen[vulnKey] = true
			toFetch = append(toFetch, vulnPkg{batchVuln: batchVuln, pkg: pkg})
		}
	}

	// Second pass: fetch details concurrently with bounded parallelism.
	const maxConcurrentFetches = 20
	sem := make(chan struct{}, maxConcurrentFetches)
	detailCache := make(map[string]*osvVuln)
	var mu sync.Mutex
	var wg sync.WaitGroup

	uniqueIDs := make(map[string]bool)
	for _, vp := range toFetch {
		if uniqueIDs[vp.batchVuln.ID] {
			continue
		}
		uniqueIDs[vp.batchVuln.ID] = true
		wg.Add(1)
		sem <- struct{}{}
		go func(id string) {
			defer wg.Done()
			defer func() { <-sem }()
			vuln, err := m.fetchVulnDetails(ctx, id)
			if err == nil {
				m.enrichVulnDetailsFromAliases(ctx, vuln)
				mu.Lock()
				detailCache[id] = vuln
				mu.Unlock()
			}
		}(vp.batchVuln.ID)
	}
	wg.Wait()

	// Third pass: assemble vulnerability results using cached details.
	var vulns []models.Vulnerability
	for _, vp := range toFetch {
		fullVuln, ok := detailCache[vp.batchVuln.ID]
		if !ok {
			// Fall back to whatever the batch response provided. The OSV
			// batch endpoint is often ID-only, but when it includes severity
			// or affected ranges we should not discard that usable signal.
			vulns = append(vulns, osvVulnToVulnerability(vp.batchVuln, vp.pkg))
			continue
		}

		vulns = append(vulns, osvVulnToVulnerability(*fullVuln, vp.pkg))
	}

	return vulns, nil
}

func (m *OSVMatcher) lookupBatch(ctx context.Context, batchReq osvBatchRequest) (*osvBatchResponse, error) {
	body, err := json.Marshal(batchReq)
	if err != nil {
		return nil, fmt.Errorf("marshal osv request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, osvBatchURL, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("create osv request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := m.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("osv api request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("osv api returned status %d", resp.StatusCode)
	}

	var batchResp osvBatchResponse
	if err := feeds.Decode(resp.Body, 8<<20, &batchResp); err != nil {
		return nil, fmt.Errorf("decode osv response: %w", err)
	}

	return &batchResp, nil
}

func osvVulnToVulnerability(v osvVuln, pkg models.Package) models.Vulnerability {
	vuln := models.Vulnerability{
		ID:          v.ID,
		Aliases:     v.Aliases,
		Summary:     v.Summary,
		Details:     v.Details,
		Severity:    parseSeverityWithFallback(&v),
		Score:       extractCVSSScoreWithFallback(&v),
		Package:     pkg,
		Source:      models.SourceOSV,
		PublishedAt: v.Published,
	}

	for _, affected := range v.Affected {
		for _, r := range affected.Ranges {
			for _, event := range r.Events {
				if event.Fixed != "" {
					vuln.FixedIn = event.Fixed
				}
			}
		}
	}

	for _, ref := range v.References {
		vuln.References = append(vuln.References, ref.URL)
	}

	return vuln
}

const osvVulnURL = "https://api.osv.dev/v1/vulns/"

// fetchVulnDetails retrieves full vulnerability details from OSV by ID.
func (m *OSVMatcher) fetchVulnDetails(ctx context.Context, id string) (*osvVuln, error) {
	// Escape the vulnerability ID so it cannot alter the request path
	// (IDs originate from API responses, not local trusted data).
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, osvVulnURL+url.PathEscape(id), nil)
	if err != nil {
		return nil, err
	}

	resp, err := m.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("osv vuln api returned status %d for %s", resp.StatusCode, id)
	}

	var vuln osvVuln
	if err := feeds.Decode(resp.Body, 2<<20, &vuln); err != nil {
		return nil, err
	}

	return &vuln, nil
}

func (m *OSVMatcher) enrichVulnDetailsFromAliases(ctx context.Context, vuln *osvVuln) {
	if vuln == nil {
		return
	}
	if parseSeverityWithFallback(vuln) != models.SeverityUnknown && extractCVSSScoreWithFallback(vuln) > 0 {
		return
	}

	for _, alias := range vuln.Aliases {
		if !strings.HasPrefix(strings.ToUpper(alias), "CVE-") || strings.EqualFold(alias, vuln.ID) {
			continue
		}
		aliasVuln, err := m.fetchVulnDetails(ctx, alias)
		if err != nil {
			continue
		}
		mergeOSVAliasDetails(vuln, aliasVuln)
		if parseSeverityWithFallback(vuln) != models.SeverityUnknown && extractCVSSScoreWithFallback(vuln) > 0 {
			return
		}
	}
}

func mergeOSVAliasDetails(dst, src *osvVuln) {
	if dst == nil || src == nil {
		return
	}

	if len(src.Severity) > 0 && (parseSeverityWithFallback(dst) == models.SeverityUnknown || extractCVSSScoreWithFallback(dst) == 0) {
		seenSeverity := make(map[string]bool, len(dst.Severity))
		for _, severity := range dst.Severity {
			seenSeverity[severity.Type+"|"+severity.Score] = true
		}
		for _, severity := range src.Severity {
			key := severity.Type + "|" + severity.Score
			if seenSeverity[key] {
				continue
			}
			dst.Severity = append(dst.Severity, severity)
			seenSeverity[key] = true
		}
	}

	seenAliases := make(map[string]bool, len(dst.Aliases)+2)
	seenAliases[dst.ID] = true
	for _, alias := range dst.Aliases {
		seenAliases[alias] = true
	}
	for _, alias := range append([]string{src.ID}, src.Aliases...) {
		if alias == "" || seenAliases[alias] {
			continue
		}
		dst.Aliases = append(dst.Aliases, alias)
		seenAliases[alias] = true
	}

	seenRefs := make(map[string]bool, len(dst.References))
	for _, ref := range dst.References {
		seenRefs[ref.URL] = true
	}
	for _, ref := range src.References {
		if ref.URL == "" || seenRefs[ref.URL] {
			continue
		}
		dst.References = append(dst.References, ref)
		seenRefs[ref.URL] = true
	}
}

// parseSeverity converts OSV severity entries to our Severity type.
// Preference order: CVSS v3 vector, CVSS v4 vector, CVSS v2 vector.
func parseSeverity(severities []osvSeverity) models.Severity {
	for _, s := range severities {
		if s.Type == "CVSS_V3" {
			return cvssVectorToSeverity(s.Score)
		}
	}
	// CVSS v4 vectors: we don't compute the full v4 score, but the base
	// metrics are close enough to v3 that the v3 calculator gives a usable
	// severity bucket for the metrics they share.
	for _, s := range severities {
		if s.Type == "CVSS_V4" {
			if sev := cvssVectorToSeverity(s.Score); sev != models.SeverityUnknown {
				return sev
			}
		}
	}
	// Try CVSS_V2 as fallback
	for _, s := range severities {
		if s.Type == "CVSS_V2" {
			return cvssVectorToSeverity(s.Score)
		}
	}
	return models.SeverityUnknown
}

// parseSeverityWithFallback tries CVSS vectors first, then falls back to
// database_specific.severity which many GHSA entries use.
func parseSeverityWithFallback(vuln *osvVuln) models.Severity {
	sev := parseSeverity(vuln.Severity)
	if sev != models.SeverityUnknown {
		return sev
	}

	// Fall back to database_specific.severity (used by GitHub Advisory)
	if vuln.DatabaseSpecific != nil {
		if sevStr, ok := vuln.DatabaseSpecific["severity"].(string); ok {
			if s := models.ParseSeverity(sevStr); s != models.SeverityUnknown {
				return s
			}
		}
	}

	// Also check affected[].database_specific.severity
	for _, aff := range vuln.Affected {
		for _, sev := range aff.Severities {
			if sev.Type == "CVSS_V3" || sev.Type == "CVSS_V4" {
				if s := cvssVectorToSeverity(sev.Score); s != models.SeverityUnknown {
					return s
				}
			}
		}
	}

	return models.SeverityUnknown
}

// extractCVSSScore extracts the numeric CVSS base score from severity entries.
func extractCVSSScore(severities []osvSeverity) float64 {
	for _, s := range severities {
		if s.Type == "CVSS_V3" {
			return computeCVSS3BaseScore(s.Score)
		}
	}
	return 0
}

func extractCVSSScoreWithFallback(vuln *osvVuln) float64 {
	if score := extractCVSSScore(vuln.Severity); score > 0 {
		return score
	}
	for _, affected := range vuln.Affected {
		if score := extractCVSSScore(affected.Severities); score > 0 {
			return score
		}
	}
	return 0
}

// cvssVectorToSeverity converts a CVSS v3 vector string to a severity level.
// Vector format: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
func cvssVectorToSeverity(vector string) models.Severity {
	score := computeCVSS3BaseScore(vector)
	if score == 0 {
		return models.SeverityUnknown
	}
	return models.ScoreToSeverity(score)
}

// computeCVSS3BaseScore calculates the CVSS v3 base score from a vector string.
// Implements the CVSS v3.1 specification for base score calculation.
func computeCVSS3BaseScore(vector string) float64 {
	parts := strings.Split(vector, "/")
	if len(parts) < 2 {
		return 0
	}

	metrics := make(map[string]string)
	for _, part := range parts {
		kv := strings.SplitN(part, ":", 2)
		if len(kv) == 2 {
			metrics[kv[0]] = kv[1]
		}
	}

	// Attack Vector
	var av float64
	switch metrics["AV"] {
	case "N":
		av = 0.85
	case "A":
		av = 0.62
	case "L":
		av = 0.55
	case "P":
		av = 0.20
	default:
		return 0
	}

	// Attack Complexity
	var ac float64
	switch metrics["AC"] {
	case "L":
		ac = 0.77
	case "H":
		ac = 0.44
	default:
		return 0
	}

	// Privileges Required (depends on Scope)
	scope := metrics["S"]
	var pr float64
	switch metrics["PR"] {
	case "N":
		pr = 0.85
	case "L":
		if scope == "C" {
			pr = 0.68
		} else {
			pr = 0.62
		}
	case "H":
		if scope == "C" {
			pr = 0.50
		} else {
			pr = 0.27
		}
	default:
		return 0
	}

	// User Interaction
	var ui float64
	switch metrics["UI"] {
	case "N":
		ui = 0.85
	case "R":
		ui = 0.62
	default:
		return 0
	}

	// Confidentiality, Integrity, Availability Impact
	impactValue := func(val string) float64 {
		switch val {
		case "H":
			return 0.56
		case "L":
			return 0.22
		case "N":
			return 0.0
		default:
			return -1
		}
	}

	c := impactValue(metrics["C"])
	i := impactValue(metrics["I"])
	a := impactValue(metrics["A"])
	if c < 0 || i < 0 || a < 0 {
		return 0
	}

	// ISS = 1 - [(1 - Confidentiality) × (1 - Integrity) × (1 - Availability)]
	iss := 1 - (1-c)*(1-i)*(1-a)

	// Impact
	var impact float64
	if scope == "U" {
		impact = 6.42 * iss
	} else if scope == "C" {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		return 0
	}

	if impact <= 0 {
		return 0
	}

	// Exploitability = 8.22 × AV × AC × PR × UI
	exploitability := 8.22 * av * ac * pr * ui

	// Base Score
	var base float64
	if scope == "U" {
		base = math.Min(impact+exploitability, 10)
	} else {
		base = math.Min(1.08*(impact+exploitability), 10)
	}

	// Round up to one decimal place
	return roundUp(base)
}

// roundUp rounds a float64 up to the nearest tenth per CVSS spec.
func roundUp(val float64) float64 {
	return math.Ceil(val*10) / 10
}
