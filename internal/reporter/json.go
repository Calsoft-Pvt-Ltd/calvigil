package reporter

import (
	"encoding/json"
	"io"

	"github.com/Calsoft-Pvt-Ltd/calvigil/internal/models"
)

// JSONReporter outputs scan results as JSON.
type JSONReporter struct{}

func init() {
	Register("json", func() Reporter { return &JSONReporter{} })
}

func (r *JSONReporter) Report(result *models.ScanResult, w io.Writer) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	// The Enterprise report schema requires arrays even for clean scans
	// and for reports without a package ecosystem (e.g. IaC).
	report := *result
	if report.Ecosystems == nil {
		report.Ecosystems = []models.Ecosystem{}
	}
	if report.Vulnerabilities == nil {
		report.Vulnerabilities = []models.Vulnerability{}
	}
	return encoder.Encode(report)
}
