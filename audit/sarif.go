package audit

import (
	"encoding/json"
	"io"
	"net/url"
	"strings"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string            `json:"id"`
	Name                 string            `json:"name"`
	ShortDescription     sarifText         `json:"shortDescription"`
	FullDescription      sarifText         `json:"fullDescription"`
	DefaultConfiguration sarifRuleConfig   `json:"defaultConfiguration"`
	Help                 sarifText         `json:"help"`
	Properties           sarifRuleMetadata `json:"properties"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifRuleMetadata struct {
	Tags []string `json:"tags"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifText       `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           sarifRegion           `json:"region"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

type sarifText struct {
	Text string `json:"text"`
}

// WriteSARIF encodes report as SARIF 2.1.0 JSON suitable for GitHub Code Scanning.
func WriteSARIF(w io.Writer, report Report) error {
	rules := make([]sarifRule, 0, len(Rules()))
	for _, r := range Rules() {
		rules = append(rules, sarifRule{
			ID:               r.ID,
			Name:             r.Name,
			ShortDescription: sarifText{Text: r.Name},
			FullDescription:  sarifText{Text: r.Description},
			DefaultConfiguration: sarifRuleConfig{
				Level: sarifLevel(r.Severity),
			},
			Help: sarifText{Text: r.Remediation},
			Properties: sarifRuleMetadata{
				Tags: []string{"security", "mcp", "external/cwe/" + strings.ToLower(r.CWE)},
			},
		})
	}

	results := make([]sarifResult, 0, len(report.Findings))
	for _, f := range report.Findings {
		line := f.Line
		if line < 1 {
			line = 1
		}
		results = append(results, sarifResult{
			RuleID:  f.RuleID,
			Level:   sarifLevel(f.Severity),
			Message: sarifText{Text: f.Message + " (" + f.Evidence + ")"},
			Locations: []sarifLocation{
				{
					PhysicalLocation: sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{
							URI: encodeSARIFURI(f.File),
						},
						Region: sarifRegion{
							StartLine: line,
						},
					},
				},
			},
		})
	}

	doc := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "mcpguard",
						Version:        report.Version,
						InformationURI: "https://github.com/h4-labs/mcpguard",
						Rules:          rules,
					},
				},
				Results: results,
			},
		},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func encodeSARIFURI(p string) string {
	slash := strings.ReplaceAll(p, `\`, `/`)
	prefix := ""
	if len(slash) >= 2 && slash[1] == ':' && ((slash[0] >= 'a' && slash[0] <= 'z') || (slash[0] >= 'A' && slash[0] <= 'Z')) {
		prefix = "file:///" + slash[:2]
		slash = slash[2:]
	}
	parts := strings.Split(slash, "/")
	for i, seg := range parts {
		if seg == "" {
			continue
		}
		parts[i] = url.PathEscape(seg)
	}
	return prefix + strings.Join(parts, "/")
}

func sarifLevel(sev string) string {
	switch strings.ToLower(sev) {
	case "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}
