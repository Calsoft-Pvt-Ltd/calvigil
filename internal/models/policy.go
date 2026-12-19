package models

import (
	"fmt"
	"time"
)

type CooldownOptions struct {
	Minimum    time.Duration
	Policy     string
	Exceptions string
}

type AgeException struct {
	Ecosystem     Ecosystem `json:"ecosystem"`
	Name          string    `json:"name"`
	Version       string    `json:"version"`
	Owner         string    `json:"owner"`
	Justification string    `json:"justification"`
	ExpiresAt     time.Time `json:"expires_at"`
}

type PackageAge struct {
	Package     Package       `json:"package"`
	PublishedAt *time.Time    `json:"published_at,omitempty"`
	EligibleAt  *time.Time    `json:"eligible_at,omitempty"`
	Status      string        `json:"status"`
	Reason      string        `json:"reason,omitempty"`
	Exception   *AgeException `json:"exception,omitempty"`
}

type Cooldown struct {
	Minimum     string       `json:"minimum"`
	Policy      string       `json:"policy"`
	Decision    string       `json:"decision"`
	Pass        bool         `json:"pass"`
	Unknown     int          `json:"unknown"`
	TooNew      int          `json:"too_new"`
	Excepted    int          `json:"excepted"`
	CoverageGap string       `json:"coverage_gap,omitempty"`
	Checks      []PackageAge `json:"checks"`
}

type PriorityOptions struct {
	Enabled     bool
	Environment string
	FailOn      string
}

type Prioritization struct {
	Environment string `json:"environment"`
	FailOn      string `json:"fail_on,omitempty"`
	Pass        bool   `json:"pass"`
	Highest     string `json:"highest,omitempty"`
	Evaluated   int    `json:"evaluated"`
}

type RiskEvidence struct {
	Score      int      `json:"score"`
	Factors    []string `json:"factors"`
	Action     string   `json:"action"`
	KEVStatus  string   `json:"kev_status"`
	KEVDate    string   `json:"kev_date,omitempty"`
	EPSSStatus string   `json:"epss_status"`
	EPSSDate   string   `json:"epss_date,omitempty"`
	EPSSCVE    string   `json:"epss_cve,omitempty"`
}

// PolicyError is checked after publishing the report, so a failed CI gate
// leaves auditable evidence. The report includes all independent decisions.
func (s *ScanResult) PolicyError() error {
	if s.Cooldown != nil && !s.Cooldown.Pass {
		return fmt.Errorf("dependency cooldown: %s", s.Cooldown.Decision)
	}
	if s.Prioritization != nil && !s.Prioritization.Pass {
		return fmt.Errorf("priority policy failed at %s", s.Prioritization.FailOn)
	}
	return nil
}
