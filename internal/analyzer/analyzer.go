package analyzer

import (
	"context"
	"net/http"
	"time"

	"github.com/Calsoft-Pvt-Ltd/calvigil/internal/models"
)

// Analyzer performs source code analysis to detect vulnerabilities.
type Analyzer interface {
	// Analyze scans source files in the given directory and returns detected vulnerabilities.
	Analyze(ctx context.Context, projectPath string, verbose bool) ([]models.Vulnerability, error)
}

// Local model calls carry source fragments. Never replay them at a redirected URL.
func modelHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}
