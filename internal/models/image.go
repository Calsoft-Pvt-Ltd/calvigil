package models

// ImageOS describes the detected distribution and the scope of advisory matching.
// Lifecycle is independent of coverage. An EOL release can still have advisories.
type ImageOS struct {
	Distribution        string `json:"distribution"`
	Release             string `json:"release"`
	Architecture        string `json:"architecture,omitempty"`
	Ecosystem           string `json:"ecosystem,omitempty"`
	Lifecycle           string `json:"lifecycle"`
	SupportEnd          string `json:"support_end,omitempty"`
	Coverage            string `json:"coverage"`
	OSPackages          int    `json:"os_packages"`
	ApplicationPackages int    `json:"application_packages"`
	CheckedPackages     int    `json:"checked_packages"`
	Recommendation      string `json:"recommendation,omitempty"`
}
