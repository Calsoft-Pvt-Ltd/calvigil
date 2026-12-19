package reporter

import (
	"fmt"
	"strings"

	"github.com/Calsoft-Pvt-Ltd/calvigil/internal/models"
)

// Keep the coverage warning visible even when severity filtering leaves no rows.
func imageSummary(info *models.ImageOS) string {
	if info == nil {
		return ""
	}
	label := strings.TrimSpace(info.Distribution + " " + info.Release)
	if info.Architecture != "" {
		label += " (" + info.Architecture + ")"
	}
	summary := fmt.Sprintf("Image OS %s · %s", label, strings.ReplaceAll(info.Lifecycle, "_", " "))
	if info.SupportEnd != "" {
		summary += " · support ends " + info.SupportEnd
	}
	summary += fmt.Sprintf(" · OS advisories %s (%d/%d packages) · %d application packages", strings.ReplaceAll(info.Coverage, "_", " "), info.CheckedPackages, info.OSPackages, info.ApplicationPackages)
	if info.Recommendation != "" {
		summary += ". " + info.Recommendation
	}
	return summary
}

func imageNeedsReview(info *models.ImageOS) bool {
	return info != nil && (info.Coverage != "checked" || info.Lifecycle != "supported")
}
