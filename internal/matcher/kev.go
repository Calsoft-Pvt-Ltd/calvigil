package matcher

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Calsoft-Pvt-Ltd/calvigil/internal/feeds"
	"github.com/Calsoft-Pvt-Ltd/calvigil/internal/models"
)

// kevDefaultURL is the CISA Known Exploited Vulnerabilities catalog feed.
const kevDefaultURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

// KEVEnricher downloads the CISA Known Exploited Vulnerabilities (KEV)
// catalog and flags vulnerabilities that are being actively exploited in
// the wild. KEV is an authoritative, freely available US-CERT source and
// requires no API key. It is an enrichment layer, not a matcher: it never
// adds new findings, it only annotates existing ones.
type KEVEnricher struct {
	client  *http.Client
	baseURL string
}

// NewKEVEnricher creates a new CISA KEV enrichment source.
func NewKEVEnricher() *KEVEnricher {
	return &KEVEnricher{
		client:  feeds.Client(),
		baseURL: kevDefaultURL,
	}
}

type kevCatalog struct {
	Released        time.Time  `json:"dateReleased"`
	Vulnerabilities []kevEntry `json:"vulnerabilities"`
}

type kevEntry struct {
	CVEID string `json:"cveID"`
}

// Enrich downloads the KEV catalog and sets KnownExploited on every
// vulnerability whose CVE ID (or alias) appears in the catalog. Failures are
// returned as an error but never remove or alter existing findings.
func (k *KEVEnricher) Enrich(ctx context.Context, vulns []models.Vulnerability) error {
	if len(vulns) == 0 {
		return nil
	}

	_, err := k.enrich(ctx, vulns)
	return err
}

func (k *KEVEnricher) enrich(ctx context.Context, vulns []models.Vulnerability) (time.Time, error) {
	var catalog kevCatalog
	if err := feeds.Get(ctx, k.client, k.baseURL, 16<<20, &catalog); err != nil {
		return time.Time{}, fmt.Errorf("kev catalog: %w", err)
	}
	if len(catalog.Vulnerabilities) == 0 {
		return time.Time{}, fmt.Errorf("empty kev catalog")
	}
	exploited := make(map[string]bool, len(catalog.Vulnerabilities))
	for _, e := range catalog.Vulnerabilities {
		if e.CVEID != "" {
			exploited[strings.ToUpper(e.CVEID)] = true
		}
	}

	for i := range vulns {
		if exploited[strings.ToUpper(vulns[i].ID)] {
			vulns[i].KnownExploited = true
			continue
		}
		for _, alias := range vulns[i].Aliases {
			if exploited[strings.ToUpper(alias)] {
				vulns[i].KnownExploited = true
				break
			}
		}
	}

	return catalog.Released, nil
}
