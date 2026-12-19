package matcher

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Calsoft-Pvt-Ltd/calvigil/internal/models"
	apk "github.com/knqyf263/go-apk-version"
	deb "github.com/knqyf263/go-deb-version"
)

var advisoryID = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._:+-]{0,159}$")

// MatchDistribution submits one query per source/version and maps the results
// back to each installed binary. Keep version and architecture on the binary.
func (m *OSVMatcher) MatchDistribution(ctx context.Context, ecosystem string, packages []models.Package) ([]models.Vulnerability, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	client := *m.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	vendor := OSVMatcher{client: &client}
	binaries := make(map[osvQuery][]int)
	var queries []osvQuery
	for i, p := range packages {
		version := p.SourceVersion
		if version == "" {
			version = p.Version
		}
		if p.Origin == "" || len(p.Origin) > 256 || len(version) > 256 || version == "" {
			return nil, fmt.Errorf("invalid source package or revision")
		}
		q := osvQuery{Package: osvPackage{Name: p.Origin, Ecosystem: ecosystem}, Version: version}
		if _, ok := binaries[q]; !ok {
			queries = append(queries, q)
		}
		binaries[q] = append(binaries[q], i)
	}

	var findings []models.Vulnerability
	for batch := range slices.Chunk(queries, 100) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		response, err := vendor.lookupBatch(ctx, osvBatchRequest{Queries: batch})
		if err != nil {
			return nil, err
		}
		if len(response.Results) != len(batch) {
			return nil, fmt.Errorf("incomplete OSV batch for %s", ecosystem)
		}
		byID := make(map[string][]osvQuery)
		var ids []string
		for i, result := range response.Results {
			if result.NextPageToken != "" {
				return nil, fmt.Errorf("incomplete paginated OSV response for %s", ecosystem)
			}
			for _, v := range result.Vulns {
				if !advisoryID.MatchString(v.ID) {
					return nil, fmt.Errorf("invalid distribution advisory ID")
				}
				if len(byID[v.ID]) == 0 {
					ids = append(ids, v.ID)
				}
				if !slices.Contains(byID[v.ID], batch[i]) {
					byID[v.ID] = append(byID[v.ID], batch[i])
				}
			}
		}
		// Retain only a small window of full advisory records. Join all workers
		// before returning, including when a detail request fails or is canceled.
		for window := range slices.Chunk(ids, 8) {
			details, err := vendor.distributionDetails(ctx, window)
			if err != nil {
				return nil, err
			}
			for _, detail := range details {
				if detail.Withdrawn != nil {
					continue
				}
				for _, q := range byID[detail.ID] {
					v, affected, err := distributionFinding(*detail, q)
					if err != nil {
						return nil, err
					}
					if !affected {
						continue
					}
					for _, idx := range binaries[q] {
						if len(findings) >= 50_000 {
							return nil, fmt.Errorf("OS finding limit exceeded")
						}
						v.Package = packages[idx]
						findings = append(findings, v)
					}
				}
			}
		}
	}
	return findings, nil
}

func (m *OSVMatcher) distributionDetails(ctx context.Context, ids []string) ([]*osvVuln, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	var first sync.Once
	var failure error
	details := make([]*osvVuln, len(ids))
	for i, id := range ids {
		wg.Go(func() {
			v, err := m.fetchVulnDetails(ctx, id)
			if err == nil && v.ID != id {
				err = fmt.Errorf("mismatched advisory ID")
			}
			if err != nil {
				first.Do(func() {
					failure = fmt.Errorf("OSV advisory %s: %w", id, err)
					cancel()
				})
				return
			}
			details[i] = v
		})
	}
	wg.Wait()
	return details, failure
}

// Scope both severity and remediation to the requested source and release.
// A fix from a different release (including Ubuntu Pro) is not interchangeable.
func distributionFinding(v osvVuln, q osvQuery) (models.Vulnerability, bool, error) {
	var scoped []osvAffected
	var fix string
	var matched, uncertain bool
	for _, a := range v.Affected {
		if a.Package != q.Package {
			continue
		}
		scoped = append(scoped, a)
		if slices.Contains(a.Versions, q.Version) {
			matched = true
		}
		if len(a.Ranges) == 0 && len(a.Versions) == 0 {
			uncertain = true
		}
		for _, r := range a.Ranges {
			affected, boundary, ok := affectedRevision(q, r)
			if !ok {
				uncertain = true
				continue
			}
			if affected {
				matched = true
				if boundary == "" || (fix != "" && fix != boundary) {
					uncertain = true
				}
				fix = boundary
			}
		}
	}
	if len(scoped) == 0 {
		return models.Vulnerability{}, false, fmt.Errorf("advisory %s lacks the requested distribution package", v.ID)
	}
	if !matched && !uncertain {
		return models.Vulnerability{}, false, nil
	}
	// If the local parser cannot prove the boundary, retain OSV's exact-version
	// match without inventing a fix or suppressing a potential finding.
	if uncertain {
		fix = ""
	}
	v.Affected = scoped
	finding := osvVulnToVulnerability(v, models.Package{})
	finding.FixedIn = fix
	return finding, true, nil
}

// Return whether the installed revision falls in an affected interval, its
// exclusive fix (if any), and whether the evidence was comparable.
func affectedRevision(q osvQuery, r osvRange) (bool, string, bool) {
	if r.Type != "ECOSYSTEM" || len(r.Events) == 0 {
		return false, "", false
	}
	open, inRange := false, false
	for _, e := range r.Events {
		if e.Introduced != "" {
			if open {
				return false, "", false
			}
			open = true
			inRange = true
			if e.Introduced != "0" {
				cmp, ok := compareRevision(q, e.Introduced)
				if !ok {
					return false, "", false
				}
				inRange = cmp >= 0
			}
			continue
		}
		if !open {
			return false, "", false
		}
		open = false
		end := e.Fixed
		if e.LastAffected != "" {
			end = e.LastAffected
		}
		if e.Limit != "" {
			end = e.Limit
		}
		cmp, ok := compareRevision(q, end)
		if !ok {
			return false, "", false
		}
		if inRange && (cmp < 0 || (cmp == 0 && e.LastAffected != "")) {
			return true, e.Fixed, true
		}
	}
	return open && inRange, "", true
}

func compareRevision(q osvQuery, boundary string) (int, bool) {
	if boundary == "" || len(boundary) > 256 || len(q.Version) > 256 {
		return 0, false
	}
	if strings.HasPrefix(q.Package.Ecosystem, "Alpine:") {
		installed, err := apk.NewVersion(q.Version)
		fixed, err2 := apk.NewVersion(boundary)
		if err != nil || err2 != nil {
			return 0, false
		}
		return installed.Compare(fixed), true
	}
	installed, err := deb.NewVersion(q.Version)
	fixed, err2 := deb.NewVersion(boundary)
	if err != nil || err2 != nil {
		return 0, false
	}
	return installed.Compare(fixed), true
}
