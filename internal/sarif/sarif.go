package sarif

import (
	"encoding/json"
	"io"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/saintose1/plugin-guard/internal/buildinfo"
	"github.com/saintose1/plugin-guard/internal/filetxn"
	"github.com/saintose1/plugin-guard/internal/model"
)

type object = map[string]any

func Write(path string, artifacts []model.Artifact) error {
	results, rules := []object{}, []object{}
	seen := map[string]bool{}
	for _, a := range artifacts {
		for _, f := range a.Findings {
			if !seen[f.RuleID] {
				rules = append(rules, object{"id": f.RuleID, "shortDescription": object{"text": f.Title}, "help": object{"text": f.Remediation}})
				seen[f.RuleID] = true
			}
			level := "note"
			if f.Severity.Rank() >= 4 {
				level = "error"
			} else if f.Severity == "medium" {
				level = "warning"
			}
			ev := f.Evidence
			name := filepath.ToSlash(ev.File)
			if name == "." {
				name = filepath.Base(a.InstallPath)
			}
			if a.RepoPath != "" {
				name = a.RepoPath
				if filepath.Base(name) != ev.File && ev.File != "." {
					name += "/" + filepath.ToSlash(ev.File)
				}
			}
			if a.Kind == "vsix" {
				name = filepath.Base(a.InstallPath) + "/" + name
			}
			uri := (&url.URL{Path: strings.ReplaceAll(name, "\\", "/")}).String()
			loc := object{"artifactLocation": object{"uri": uri}, "region": object{"startLine": max(1, ev.Line), "startColumn": max(1, ev.Col)}}
			results = append(results, object{"ruleId": f.RuleID, "level": level, "message": object{"text": a.ID + " — " + f.Description}, "locations": []object{{"physicalLocation": loc}}})
		}
	}
	driver := object{"name": "PluginGuard", "version": buildinfo.Version, "rules": rules}
	report := object{"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": []object{{"tool": object{"driver": driver}, "columnKind": "unicodeCodePoints", "results": results}}}
	return filetxn.Write(path, func(w io.Writer) error { return json.NewEncoder(w).Encode(report) })
}
