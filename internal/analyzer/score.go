package analyzer

import (
	"slices"

	"github.com/saintose1/plugin-guard/internal/config"
	"github.com/saintose1/plugin-guard/internal/model"
)

func Score(a *model.Artifact, p config.Policy) {
	allowed := slices.Contains(p.AllowArtifacts, a.ID)
	suppressed := func(f model.Finding) bool { return allowed || slices.Contains(p.AllowRules, f.RuleID) }
	if a.Drift != nil {
		a.Drift.NewFindings = slices.DeleteFunc(a.Drift.NewFindings, suppressed)
	}
	a.Findings = slices.DeleteFunc(a.Findings, suppressed)
	c := a.Capabilities
	score := 0
	for i, f := range a.Findings {
		if f.RuleID == "MAN_WILDCARD_ACTIVATE" && (c.ShellExec || c.FSReadSensitive) {
			f.Severity = "high"
			a.Findings[i] = f
		}
		switch f.Severity {
		case "critical":
			score += 80
		case "high":
			score += 40
		case "medium":
			score += 15
		case "low":
			score += 5
		}
	}
	// A bundle can contain unrelated libraries. Without a corroborating finding
	// count its strongest capability pair once, retaining the full telemetry.
	compound := 0
	add := func(n int) {
		if a.FileCount > 50 && score < 15 {
			compound = max(compound, n)
		} else {
			compound += n
		}
	}
	if c.FSReadSensitive && c.NetworkOutbound {
		add(35)
	}
	if c.DynamicEval && c.NetworkOutbound {
		add(30)
	}
	if c.StartupHook && (c.ShellExec || has(a, "CODE_CRED_HARVEST")) {
		add(25)
	}
	score += compound
	if allowed {
		score = 0
	}
	a.Score = min(100, score)
	switch {
	case score >= 80:
		a.Grade = "F"
	case score >= 60:
		a.Grade = "D"
	case score >= 35:
		a.Grade = "C"
	case score >= 15:
		a.Grade = "B"
	default:
		a.Grade = "A"
	}
}
