// Package cooldown evaluates lockfile releases before dependency installation.
package cooldown

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/Calsoft-Pvt-Ltd/calvigil/internal/feeds"
	"github.com/Calsoft-Pvt-Ltd/calvigil/internal/models"
)

type key struct {
	ecosystem     models.Ecosystem
	name, version string
	unavailable   bool
}

var (
	npmName         = regexp.MustCompile(`^(@[a-zA-Z0-9][a-zA-Z0-9._-]*/)?[a-zA-Z0-9][a-zA-Z0-9._-]*$`)
	npmVersion      = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.+-]+)?$`)
	pythonName      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*$`)
	pythonVersion   = regexp.MustCompile(`^v?[0-9][0-9a-zA-Z.!+_-]*$`)
	pythonSeparator = regexp.MustCompile(`[-_.]+`)
)

func release(eco models.Ecosystem, name, version string) key {
	if eco == models.EcosystemPyPI {
		name = pythonSeparator.ReplaceAllString(strings.ToLower(name), "-")
	}
	return key{ecosystem: eco, name: name, version: version}
}

func (k key) exact() bool {
	if len(k.name) > 214 || len(k.version) > 200 {
		return false
	}
	switch k.ecosystem {
	case models.EcosystemNpm:
		return npmName.MatchString(k.name) && npmVersion.MatchString(k.version)
	case models.EcosystemPyPI:
		return pythonName.MatchString(k.name) && pythonVersion.MatchString(k.version)
	}
	return false
}

// Validate checks the policy options before any scan starts.
func Validate(o models.CooldownOptions) error {
	if o.Minimum < 0 || (o.Minimum == 0 && (o.Exceptions != "" || (o.Policy != "" && o.Policy != "warn"))) {
		return fmt.Errorf("a positive --minimum-package-age is required")
	}
	switch o.Policy {
	case "", "warn", "require-approval", "block":
		return nil
	}
	return fmt.Errorf("invalid --package-age-policy (use warn, require-approval or block)")
}

func validText(value string, limit int) bool {
	return strings.TrimSpace(value) != "" && len(value) <= limit && strings.IndexFunc(value, unicode.IsControl) < 0
}

func exceptions(path string) (map[key]*models.AgeException, error) {
	if path == "" {
		return nil, nil
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return nil, fmt.Errorf("expected a regular JSON file of at most 1 MiB")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	d := json.NewDecoder(io.LimitReader(f, 1<<20))
	d.DisallowUnknownFields()
	var entries []models.AgeException
	if err := d.Decode(&entries); err != nil {
		return nil, err
	}
	if d.Decode(new(any)) != io.EOF || entries == nil {
		return nil, fmt.Errorf("expected one JSON array")
	}
	result := make(map[key]*models.AgeException)
	for i, e := range entries {
		k := release(e.Ecosystem, e.Name, e.Version)
		if !k.exact() || e.ExpiresAt.IsZero() || result[k] != nil || !validText(e.Owner, 120) || !validText(e.Justification, 1000) {
			return nil, fmt.Errorf("invalid or duplicate package age exception at index %d", i)
		}
		result[k] = &entries[i]
	}
	return result, nil
}

// Evaluate deduplicates registry work while retaining each exact release's
// evidence. Missing data is a separate policy input, never a zero-risk date.
func Evaluate(ctx context.Context, packages []models.Package, o models.CooldownOptions, offline, incomplete bool, now time.Time) (*models.Cooldown, error) {
	return evaluate(ctx, feeds.Client(), packages, o, offline, incomplete, now)
}

func evaluate(ctx context.Context, client *http.Client, packages []models.Package, o models.CooldownOptions, offline, incomplete bool, now time.Time) (*models.Cooldown, error) {
	if err := Validate(o); err != nil {
		return nil, err
	}
	if o.Minimum == 0 {
		return nil, nil
	}
	if o.Policy == "" {
		o.Policy = "warn"
	}
	approved, err := exceptions(o.Exceptions)
	if err != nil {
		return nil, fmt.Errorf("package age exceptions: %w", err)
	}
	report := &models.Cooldown{Minimum: o.Minimum.String(), Policy: o.Policy, Decision: "allow", Pass: true, Checks: []models.PackageAge{}}
	seen := map[key]bool{}
	for _, p := range packages {
		if p.Ecosystem != models.EcosystemPyPI && p.Ecosystem != models.EcosystemNpm {
			continue
		}
		k := release(p.Ecosystem, p.Name, p.Version)
		k.unavailable = p.RegistryUnavailable
		if seen[k] {
			continue
		}
		seen[k] = true
		if len(seen) > 20_000 {
			return nil, fmt.Errorf("package age check limit exceeded")
		}
		report.Checks = append(report.Checks, models.PackageAge{Package: p})
	}
	slices.SortFunc(report.Checks, func(a, b models.PackageAge) int {
		if byPURL := strings.Compare(a.Package.PURL, b.Package.PURL); byPURL != 0 {
			return byPURL
		}
		return strings.Compare(a.Package.FilePath, b.Package.FilePath)
	})
	if len(report.Checks) == 0 {
		report.CoverageGap = "No npm or Python releases found. Verify the lockfiles."
	}
	if incomplete {
		report.CoverageGap = "Inventory is incomplete. Review scanner warnings and lockfiles."
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	var wg sync.WaitGroup
	const workers = 6
	for n := range min(workers, len(report.Checks)) {
		wg.Go(func() {
			for i := n; i < len(report.Checks); i += workers {
				check := &report.Checks[i]
				k := release(check.Package.Ecosystem, check.Package.Name, check.Package.Version)
				assessRelease(lookupCtx, client, check, k, approved[k], offline, now, o.Minimum)
			}
		})
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	pending := report.CoverageGap != ""
	for _, check := range report.Checks {
		switch check.Status {
		case "eligible":
			continue
		case "unknown":
			report.Unknown++
		case "too_new":
			report.TooNew++
		}
		if check.Exception != nil && now.Before(check.Exception.ExpiresAt) {
			report.Excepted++
			continue
		}
		pending = true
	}
	if pending {
		switch o.Policy {
		case "warn":
			report.Decision = "warn"
		case "require-approval":
			report.Decision = "require_approval"
			report.Pass = false
		case "block":
			report.Decision = "block_release"
			report.Pass = false
		}
	}
	return report, nil
}

func assessRelease(ctx context.Context, client *http.Client, check *models.PackageAge, k key, exception *models.AgeException, offline bool, now time.Time, minimum time.Duration) {
	check.Status = "unknown"
	if !k.exact() || check.Package.RegistryUnavailable {
		check.Reason = "An exact public registry version is required."
		return
	}
	check.Exception = exception
	if offline {
		check.Reason = "Offline inventory. Publication date unavailable."
		return
	}
	if ctx.Err() != nil {
		check.Reason = "Registry lookup deadline reached."
		return
	}
	published, err := publication(ctx, client, k)
	if err != nil || published.IsZero() || published.After(now) {
		check.Reason = "Publication date unavailable or invalid. Verify with the registry."
		return
	}
	eligible := published.Add(minimum)
	check.PublishedAt = &published
	check.EligibleAt = &eligible
	if now.Before(eligible) {
		check.Status = "too_new"
		check.Reason = "Wait until the eligibility date or obtain a reviewed exception."
		return
	}
	check.Status = "eligible"
	check.Exception = nil
}

func publication(ctx context.Context, client *http.Client, k key) (time.Time, error) {
	if k.ecosystem == models.EcosystemNpm {
		var doc struct {
			Time map[string]string `json:"time"`
		}
		if err := feeds.Get(ctx, client, "https://registry.npmjs.org/"+url.PathEscape(k.name), 16<<20, &doc); err != nil {
			return time.Time{}, err
		}
		return time.Parse(time.RFC3339, doc.Time[k.version])
	}
	var doc struct {
		URLs []struct {
			Uploaded time.Time `json:"upload_time_iso_8601"`
		} `json:"urls"`
	}
	endpoint := "https://pypi.org/pypi/" + url.PathEscape(k.name) + "/" + url.PathEscape(k.version) + "/json"
	if err := feeds.Get(ctx, client, endpoint, 2<<20, &doc); err != nil {
		return time.Time{}, err
	}
	// Use the newest uploaded file so a wheel added later observes the same hold.
	var latest time.Time
	for _, file := range doc.URLs {
		if file.Uploaded.IsZero() {
			return time.Time{}, fmt.Errorf("missing upload time")
		}
		if file.Uploaded.After(latest) {
			latest = file.Uploaded
		}
	}
	return latest, nil
}
