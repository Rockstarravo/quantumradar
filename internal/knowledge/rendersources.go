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

// sourceUse is one quoted passage and the rules that use it.
type sourceUse struct{ source, section, quote string }

// sourceUses lists what the rules quote: each passage once, in the order
// the rules first use it, with how each rule uses it; the notes shown
// with ratings; and the rules no source rates.
type sourceUses struct {
	order          []sourceUse
	uses           map[sourceUse][]string
	notes, unrated []string
}

func (u *sourceUses) add(q Quote, how string) {
	k := sourceUse{q.Source, q.Section, q.Quote}
	if _, seen := u.uses[k]; !seen {
		u.order = append(u.order, k)
	}
	if !slices.Contains(u.uses[k], how) {
		u.uses[k] = append(u.uses[k], how)
	}
}

func collectUses(rules []Rule) *sourceUses {
	u := &sourceUses{uses: map[sourceUse][]string{}}
	for _, rule := range rules {
		if rule.ExposureBasis != nil {
			u.add(*rule.ExposureBasis, fmt.Sprintf("%s: exposure %s", rule.ID, rule.Exposure))
		}
		for _, rt := range rule.Ratings {
			u.add(rt.Basis, fmt.Sprintf("%s: %s", rule.ID, rt.Classical))
			for _, q := range rt.Support {
				u.add(q, fmt.Sprintf("%s: supports %s", rule.ID, rt.Classical))
			}
			if d := rt.Until; d != nil {
				u.add(Quote{Source: d.Source, Section: d.Section, Quote: d.Quote}, fmt.Sprintf("%s: date %s", rule.ID, d.Date))
			}
			if rt.Note != "" {
				u.notes = append(u.notes, fmt.Sprintf("- %s, %s: %s", rule.ID, authorityLabel(rt.Authority), rt.Note))
			}
		}
		if len(rule.Ratings) == 0 && rule.Algorithm != "" {
			u.unrated = append(u.unrated, "`"+rule.ID+"`")
		}
	}
	return u
}

const sourcesPreamble = `# Rule sources

<!-- Generated from internal/knowledge/baseline.json by "go run ./internal/knowledge/rulesources". Do not edit: a test fails when this file differs from the rules. -->

Every rating and every quantum exposure in the built-in rules rests on a sentence quoted from a named publication. This list is generated from the rules, so it shows exactly what they quote.

- Each authority rates a finding on its own; a source silent on a subject gives no rating ("not covered"). The strictest known rating is the headline, and on a tie the first authority in the order below names it.
- A draft never decides a rating: it appears only as support or as a dated note.
- A quote marked as a table row joins the row's cells with " | ".

`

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
	u := collectUses(doc.Rules)
	sources, place := map[string]Source{}, map[string]int{}
	for i, s := range doc.Sources {
		sources[s.ID], place[s.ID] = s, i
	}
	// Quotes are listed by source, in the ruleset's order of sources, each
	// source's quotes in the order the rules first use them.
	slices.SortStableFunc(u.order, func(x, y sourceUse) int { return place[x.source] - place[y.source] })
	var b bytes.Buffer
	b.WriteString(sourcesPreamble)
	fmt.Fprintf(&b, "Ruleset %s, released %s.\n", doc.ReleaseVersion, doc.ReleasedAt)
	for _, a := range authorities {
		writeAuthority(&b, a, u, sources)
	}
	if len(u.notes) > 0 {
		b.WriteString("\n## Notes shown with ratings\n\n")
		b.WriteString(strings.Join(u.notes, "\n") + "\n")
	}
	if len(u.unrated) > 0 {
		b.WriteString("\n## Algorithms no source rates\n\nTheir headline is unknown until a source covers them: " + strings.Join(u.unrated, ", ") + ".\n")
	}
	return b.Bytes(), nil
}

// writeAuthority writes one authority's table of quotes.
func writeAuthority(b *bytes.Buffer, a Authority, u *sourceUses, sources map[string]Source) {
	fmt.Fprintf(b, "\n## %s\n\n", a.Label)
	var rows []sourceUse
	for _, k := range u.order {
		if sources[k.source].Authority == a.ID {
			rows = append(rows, k)
		}
	}
	if len(rows) == 0 {
		b.WriteString("No rule quotes this authority yet.\n")
		return
	}
	b.WriteString("| Source | Category | Status | Checked | Section | Quote | Rules |\n| --- | --- | --- | --- | --- | --- | --- |\n")
	for _, k := range rows {
		s := sources[k.source]
		title := cell(s.Title)
		if s.Note != "" {
			title += " (note: " + cell(s.Note) + ")"
		}
		fmt.Fprintf(b, "| [%s](%s) | %s | %s | %s | %s | %s | %s |\n", title, s.URL, s.Category, s.Status, s.CheckedOn,
			cell(k.section), cell(k.quote), cell(strings.Join(u.uses[k], "; ")))
	}
}

func authorityLabel(id string) string {
	a, _ := authorityByID(id)
	return a.Label
}

// cell makes text safe inside a Markdown table cell.
func cell(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), "|", `\|`)
}
