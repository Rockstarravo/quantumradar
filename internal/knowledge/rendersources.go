package knowledge

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// RuleSourcesPath is where the generated list of rule sources is kept,
// from the repository root.
const RuleSourcesPath = "docs/RULE_SOURCES.md"

// RenderSources writes docs/RULE_SOURCES.md from a ruleset: for each
// authority, one table with every quote the rules use, its source and
// section, and the rules it supports. The ruleset must load.
func RenderSources(data []byte) ([]byte, error) {
	if _, err := Load(data); err != nil {
		return nil, err
	}
	var doc document
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	type key struct{ source, section, quote string }
	uses := map[key][]string{}
	var order []key
	add := func(q Quote, how string) {
		k := key{q.Source, q.Section, q.Quote}
		if _, seen := uses[k]; !seen {
			order = append(order, k)
		}
		if !slices.Contains(uses[k], how) {
			uses[k] = append(uses[k], how)
		}
	}
	var notes, unrated []string
	for _, rule := range doc.Rules {
		if rule.ExposureBasis != nil {
			add(*rule.ExposureBasis, fmt.Sprintf("%s: exposure %s", rule.ID, rule.Exposure))
		}
		for _, rt := range rule.Ratings {
			add(rt.Basis, fmt.Sprintf("%s: %s", rule.ID, rt.Classical))
			for _, q := range rt.Support {
				add(q, fmt.Sprintf("%s: supports %s", rule.ID, rt.Classical))
			}
			if u := rt.Until; u != nil {
				add(Quote{Source: u.Source, Section: u.Section, Quote: u.Quote}, fmt.Sprintf("%s: date %s", rule.ID, u.Date))
			}
			if rt.Note != "" {
				notes = append(notes, fmt.Sprintf("- %s, %s: %s", rule.ID, authorityLabel(rt.Authority), rt.Note))
			}
		}
		if len(rule.Ratings) == 0 && rule.Algorithm != "" {
			unrated = append(unrated, "`"+rule.ID+"`")
		}
	}
	sources, place := map[string]Source{}, map[string]int{}
	for i, s := range doc.Sources {
		sources[s.ID], place[s.ID] = s, i
	}
	// Quotes are listed by source, in the ruleset's order of sources, each
	// source's quotes in the order the rules first use them.
	slices.SortStableFunc(order, func(x, y key) int { return place[x.source] - place[y.source] })
	var b bytes.Buffer
	b.WriteString(`# Rule sources

<!-- Generated from internal/knowledge/baseline.json by "go run ./internal/knowledge/rulesources". Do not edit: a test fails when this file differs from the rules. -->

Every rating and every quantum exposure in the built-in rules rests on a sentence quoted from a named publication. This list is generated from the rules, so it shows exactly what they quote.

- Each authority rates a finding on its own; a source silent on a subject gives no rating ("not covered"). The strictest known rating is the headline, and on a tie the first authority in the order below names it.
- A draft never decides a rating: it appears only as support or as a dated note.
- A quote marked as a table row joins the row's cells with " | ".

`)
	fmt.Fprintf(&b, "Ruleset %s, released %s.\n", doc.ReleaseVersion, doc.ReleasedAt)
	for _, a := range authorities {
		var rows []key
		for _, k := range order {
			if sources[k.source].Authority == a.ID {
				rows = append(rows, k)
			}
		}
		fmt.Fprintf(&b, "\n## %s\n\n", a.Label)
		if len(rows) == 0 {
			b.WriteString("No rule quotes this authority yet.\n")
			continue
		}
		b.WriteString("| Source | Category | Status | Checked | Section | Quote | Rules |\n| --- | --- | --- | --- | --- | --- | --- |\n")
		for _, k := range rows {
			s := sources[k.source]
			title := cell(s.Title)
			if s.Note != "" {
				title += " (note: " + cell(s.Note) + ")"
			}
			fmt.Fprintf(&b, "| [%s](%s) | %s | %s | %s | %s | %s | %s |\n", title, s.URL, s.Category, s.Status, s.CheckedOn,
				cell(k.section), cell(k.quote), cell(strings.Join(uses[k], "; ")))
		}
	}
	if len(notes) > 0 {
		b.WriteString("\n## Notes shown with ratings\n\n")
		b.WriteString(strings.Join(notes, "\n") + "\n")
	}
	if len(unrated) > 0 {
		b.WriteString("\n## Algorithms no source rates\n\nTheir headline is unknown until a source covers them: " + strings.Join(unrated, ", ") + ".\n")
	}
	return b.Bytes(), nil
}

func authorityLabel(id string) string {
	a, _ := authorityByID(id)
	return a.Label
}

// cell makes text safe inside a Markdown table cell.
func cell(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), "|", `\|`)
}
