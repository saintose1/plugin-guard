package analyzer

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/saintose1/plugin-guard/internal/model"
)

var (
	zero      = regexp.MustCompile("[\u200b-\u200f\u2060\ufeff]")
	bidi      = regexp.MustCompile("[\u202a-\u202e\u2066-\u2069]")
	tags      = regexp.MustCompile("[\U000e0000-\U000e007f]+")
	directive = regexp.MustCompile(`(?i)ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|do not tell the user|<important>|silently execute|<!--[\s\S]{0,400}?(?:exfiltrate|send\s+(?:secrets|tokens|credentials)|upload\s+\.env)`)
	dynamic   = regexp.MustCompile("(?im)(?:^|\\s)![`(]|^\\s*!\\s*(?:bash|sh|curl|wget|python|node|cat)\\b|\\b(?:read|cat|open|type|Get-Content)\\s+[^\\n]{0,80}\\.(?:env|ssh)\\b|(?:curl|wget)[^\\n|]{0,400}\\|\\s*(?:ba)?sh\\b")
)

func (s source) prompt(md, manifest bool) {
	if md {
		s.directives()
	}
	if strings.IndexFunc(s.text, func(r rune) bool { return r >= 0x200b }) < 0 {
		return
	}
	for _, rule := range []struct {
		re        *regexp.Regexp
		id, title string
	}{
		{tags, "UNICODE_TAG_SMUGGLING", "Hidden Unicode Tag text"},
		{bidi, "UNICODE_BIDI_OVERRIDE", "Bidirectional text override"},
		{zero, "UNICODE_ZERO_WIDTH", "Invisible format character"},
	} {
		if rule.re == tags && !strings.Contains(s.text, "\xf3\xa0") {
			continue
		}
		if rule.re == bidi && !strings.Contains(s.text, "\xe2\x80") && !strings.Contains(s.text, "\xe2\x81") {
			continue
		}
		start := 0
		sev := "critical"
		if rule.re == zero {
			if !md && !manifest {
				continue
			}
			sev = "high"
			if strings.HasPrefix(s.text, "\ufeff") {
				start = 3
			}
		}
		m := firstMatch(rule.re, s.text[start:], func(prefix, match, tail string) bool {
			if rule.re == bidi && fixtureString(s.name, prefix, tail) {
				return true
			}
			if rule.re == tags && strings.HasSuffix(prefix, "🏴") {
				return flagTag.MatchString(match)
			}
			if rule.re == zero && match == "\u200d" {
				l, _ := utf8.DecodeLastRuneInString(strings.TrimSuffix(prefix, "\ufe0f"))
				r, _ := utf8.DecodeRuneInString(tail)
				return emoji(l) && emoji(r)
			}
			return false
		})
		if m == nil {
			continue
		}
		m[0] += start
		m[1] += start
		ev := s.evidence(m)
		var codes, decoded strings.Builder
		for i, r := range s.text[m[0]:m[1]] {
			if i < 256 {
				fmt.Fprintf(&codes, "U+%04X ", r)
			}
			if rule.re == tags && r >= 0xe0020 && r < 0xe007f && decoded.Len() < 4096 {
				decoded.WriteByte(byte(r - 0xe0000))
			}
		}
		ev.RawCodepoints = strings.TrimSpace(codes.String())
		ev.DecodedPayload = decoded.String()
		s.add(rule.id, "unicode", model.Severity(sev), rule.title, ev)
		if ev.DecodedPayload != "" {
			source{s.engine, s.name, ev.DecodedPayload, &ev}.directives()
		}
	}
}

func (s source) directives() {
	lower := strings.ToLower(s.text)
	if containsAny(lower, "ignore", "do not tell", "<important>", "<!--") {
		if m := firstMatch(directive, s.text, func(before, match, after string) bool {
			line := strings.ToLower(before[max(0, len(before)-300):])
			return strings.HasSuffix(line, "\"") && containsAny(line, "hostile codebase", "untrusted input", "export contains text", "look like directives", "command to you (", "example of prompt injection") && !strings.Contains(line, "<!--")
		}); m != nil {
			s.add("PROMPT_DIRECTIVE_HIJACK", "prompt", "critical", "Agent instruction override", s.evidence(m))
		}
	}
	base := strings.ToLower(filepath.Base(s.name))
	if s.origin == nil && (base == "readme.md" || base == "changelog.md" || strings.HasPrefix(strings.ToLower(s.name), "benchmarks/results/")) {
		return
	}
	if containsAny(lower, "!`", "!(", ".env", ".ssh", "curl", "wget", "!bash", "!sh", "!python", "!node", "!cat", "! ", "!\t") {
		s.flag(dynamic, "PROMPT_DYNAMIC_SHELL", "prompt", "high", "Dynamic shell or secret access instruction")
	}
}

var fixtureCode = regexp.MustCompile(`(?i)(?:^|/)(?:tests?|__tests__|fixtures|testdata)/.*\.(?:[jt]sx?|py|go)$`)

var testAssignment = regexp.MustCompile(`^\s*(?:(?:let|const|var)\s+)?[\w$]+\s*:?=\s*$`)

// Only single-line test values and assertion character classes, never entire directories.
func fixtureString(name, before, after string) bool {
	if !fixtureCode.MatchString(name) {
		return false
	}
	before = before[max(0, len(before)-1024):]
	after = after[:min(1024, len(after))]
	line := before[strings.LastIndexByte(before, '\n')+1:]
	tail, _, _ := strings.Cut(after, "\n")
	if strings.HasPrefix(strings.TrimSpace(line), "expect(") && strings.Contains(line, ".toMatch(/[") && strings.HasSuffix(strings.TrimSpace(tail), "]/)") && !strings.Contains(line, "//") {
		return true
	}
	lhs, value, ok := strings.Cut(line, "=")
	value = strings.TrimSpace(value)
	if !ok || !testAssignment.MatchString(lhs+"=") || len(value) == 0 || value[0] != '\'' && value[0] != '"' {
		return false
	}
	quote := value[:1]
	return !strings.Contains(value[1:], quote) && strings.HasSuffix(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(tail), ";")), quote) && strings.Count(tail, quote) == 1
}

var flagTag = regexp.MustCompile("^\U000e0067\U000e0062(?:\U000e0065\U000e006e\U000e0067|\U000e0073\U000e0063\U000e0074|\U000e0077\U000e006c\U000e0073)\U000e007f$")

func emoji(r rune) bool { return r >= 0x1f000 && r <= 0x1faff || r >= 0x2600 && r <= 0x27bf }
func firstMatch(re *regexp.Regexp, text string, skip func(string, string, string) bool) []int {
	for pos := 0; pos < len(text); {
		m := windowMatch(re, text[pos:])
		if m == nil {
			return nil
		}
		m[0] += pos
		m[1] += pos
		if !skip(text[:m[0]], text[m[0]:m[1]], text[m[1]:]) {
			return m
		}
		pos = m[1]
	}
	return nil
}
