package yara

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// YaraRule represents a parsed YARA rule with its metadata, string patterns,
// and condition. This is a pure-Go implementation that avoids the CGO
// dependency on libyara.
type YaraRule struct {
	Name      string            // Rule identifier
	Source    string            // Source file path
	Meta      map[string]string // Meta key-value pairs (description, author, severity, etc.)
	Strings   []YaraString      // String patterns to match
	Condition string            // Raw condition text
}

// YaraString represents a single string pattern in a YARA rule.
type YaraString struct {
	ID       string // e.g., "$s1"
	Pattern  []byte // Compiled pattern bytes
	IsHex    bool   // True if this is a hex pattern (may contain wildcards)
	HexMask  []byte // For hex patterns: 0xFF = exact match, 0x00 = wildcard
	NoCase   bool   // Case-insensitive matching
}

// Match checks whether the given data matches this rule's condition.
func (r *YaraRule) Match(data []byte) bool {
	if len(r.Strings) == 0 {
		return false
	}

	// Evaluate which strings match
	matches := make(map[string]bool)
	for i := range r.Strings {
		matches[r.Strings[i].ID] = r.Strings[i].match(data)
	}

	return evaluateCondition(r.Condition, matches, r.Strings)
}

// match checks if this string pattern is found in the data.
func (s *YaraString) match(data []byte) bool {
	if s.IsHex {
		return matchHex(data, s.Pattern, s.HexMask)
	}

	if s.NoCase {
		return bytes.Contains(bytes.ToLower(data), bytes.ToLower(s.Pattern))
	}
	return bytes.Contains(data, s.Pattern)
}

// matchHex searches data for a hex pattern with a wildcard mask.
func matchHex(data, pattern, mask []byte) bool {
	if len(pattern) == 0 {
		return false
	}
	if len(data) < len(pattern) {
		return false
	}

	for i := 0; i <= len(data)-len(pattern); i++ {
		found := true
		for j := 0; j < len(pattern); j++ {
			if mask[j] == 0xFF && data[i+j] != pattern[j] {
				found = false
				break
			}
			// mask[j] == 0x00 means wildcard, always matches
		}
		if found {
			return true
		}
	}
	return false
}

// evaluateCondition interprets a basic YARA condition string.
// Supported conditions:
//   - "any of them"
//   - "all of them"
//   - "N of them" (e.g., "2 of them")
//   - "$s1" (single variable reference)
//   - "$s1 and $s2"
//   - "$s1 or $s2"
func evaluateCondition(cond string, matches map[string]bool, strings []YaraString) bool {
	cond = strings_TrimSpace(cond)

	// "any of them"
	if cond == "any of them" {
		for _, v := range matches {
			if v {
				return true
			}
		}
		return false
	}

	// "all of them"
	if cond == "all of them" {
		if len(matches) == 0 {
			return false
		}
		for _, v := range matches {
			if !v {
				return false
			}
		}
		return true
	}

	// "N of them"
	nOfThemRe := regexp.MustCompile(`^(\d+)\s+of\s+them$`)
	if m := nOfThemRe.FindStringSubmatch(cond); m != nil {
		n := 0
		fmt.Sscanf(m[1], "%d", &n)
		count := 0
		for _, v := range matches {
			if v {
				count++
			}
		}
		return count >= n
	}

	// "X of ($s1, $s2, ...)" pattern
	nOfSetRe := regexp.MustCompile(`^(\d+|any|all)\s+of\s+\(([^)]+)\)$`)
	if m := nOfSetRe.FindStringSubmatch(cond); m != nil {
		quantifier := m[1]
		varList := parseVarList(m[2])
		count := 0
		for _, v := range varList {
			if matches[v] {
				count++
			}
		}
		switch quantifier {
		case "any":
			return count > 0
		case "all":
			return count == len(varList)
		default:
			n := 0
			fmt.Sscanf(quantifier, "%d", &n)
			return count >= n
		}
	}

	// Compound: "and" / "or" (simple flat parsing, no precedence)
	if containsWord(cond, " and ") {
		parts := splitOnWord(cond, " and ")
		for _, p := range parts {
			if !evaluateCondition(p, matches, strings) {
				return false
			}
		}
		return true
	}

	if containsWord(cond, " or ") {
		parts := splitOnWord(cond, " or ")
		for _, p := range parts {
			if evaluateCondition(p, matches, strings) {
				return true
			}
		}
		return false
	}

	// Single variable reference: "$s1"
	cond = strings_TrimSpace(cond)
	if len(cond) > 0 && cond[0] == '$' {
		return matches[cond]
	}

	return false
}

func containsWord(s, word string) bool {
	return strings_Contains(s, word)
}

func splitOnWord(s, word string) []string {
	return strings_Split(s, word)
}

func parseVarList(s string) []string {
	parts := strings_Split(s, ",")
	var result []string
	for _, p := range parts {
		p = strings_TrimSpace(p)
		if p != "" {
			result = append(result, p)
		}
	}
	return result
}

// Wrapper functions to avoid name collision with the YaraString type parameter named "strings"
func strings_TrimSpace(s string) string    { return strings.TrimSpace(s) }
func strings_Contains(s, sub string) bool  { return strings.Contains(s, sub) }
func strings_Split(s, sep string) []string { return strings.Split(s, sep) }

// LoadRulesFromDir walks a directory and parses all .yar/.yara files.
func LoadRulesFromDir(dir string) ([]*YaraRule, error) {
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		return nil, fmt.Errorf("rules directory does not exist: %s", dir)
	}

	var rules []*YaraRule

	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			return nil
		}
		ext := filepath.Ext(path)
		if ext != ".yar" && ext != ".yara" {
			return nil
		}

		data, err := os.ReadFile(path)
		if err != nil {
			return nil // skip unreadable files
		}

		parsed, err := ParseRules(string(data), path)
		if err != nil {
			return nil // skip unparseable files
		}

		rules = append(rules, parsed...)
		return nil
	})

	return rules, err
}

// ParseRules parses YARA rule text and returns all rules found.
// This is a simplified parser that handles the most common rule patterns.
func ParseRules(text string, source string) ([]*YaraRule, error) {
	var rules []*YaraRule

	// Use a state machine to parse rules
	lines := strings.Split(text, "\n")
	i := 0

	for i < len(lines) {
		line := strings.TrimSpace(lines[i])

		// Skip comments and empty lines
		if line == "" || strings.HasPrefix(line, "//") || strings.HasPrefix(line, "/*") {
			i++
			continue
		}

		// Skip imports
		if strings.HasPrefix(line, "import ") {
			i++
			continue
		}

		// Look for rule declaration: "rule RuleName {" or "rule RuleName : tag1 tag2 {"
		if strings.HasPrefix(line, "rule ") {
			rule, nextI, err := parseRule(lines, i, source)
			if err != nil {
				i++
				continue
			}
			rules = append(rules, rule)
			i = nextI
			continue
		}

		i++
	}

	return rules, nil
}

func parseRule(lines []string, startIdx int, source string) (*YaraRule, int, error) {
	line := strings.TrimSpace(lines[startIdx])

	// Extract rule name
	parts := strings.Fields(line)
	if len(parts) < 2 {
		return nil, startIdx + 1, fmt.Errorf("invalid rule declaration")
	}
	ruleName := parts[1]
	// Remove trailing colon or brace from name
	ruleName = strings.TrimRight(ruleName, ":{")

	rule := &YaraRule{
		Name:   ruleName,
		Source: source,
		Meta:   make(map[string]string),
	}

	// Find the opening brace
	i := startIdx
	for i < len(lines) && !strings.Contains(lines[i], "{") {
		i++
	}
	i++ // move past the opening brace line

	// Parse sections: meta, strings, condition
	braceDepth := 1
	for i < len(lines) && braceDepth > 0 {
		line := strings.TrimSpace(lines[i])

		if line == "}" {
			braceDepth--
			i++
			continue
		}

		if line == "meta:" {
			i++
			i = parseMetaSection(lines, i, rule)
			continue
		}

		if line == "strings:" {
			i++
			i = parseStringsSection(lines, i, rule)
			continue
		}

		if line == "condition:" {
			i++
			i = parseConditionSection(lines, i, rule)
			continue
		}

		i++
	}

	return rule, i, nil
}

func parseMetaSection(lines []string, i int, rule *YaraRule) int {
	for i < len(lines) {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			i++
			continue
		}
		// Stop at next section or closing brace
		if line == "strings:" || line == "condition:" || line == "}" {
			return i
		}

		// Parse key = "value" or key = number
		eqIdx := strings.Index(line, "=")
		if eqIdx < 0 {
			i++
			continue
		}
		key := strings.TrimSpace(line[:eqIdx])
		val := strings.TrimSpace(line[eqIdx+1:])
		// Remove quotes
		val = strings.Trim(val, "\"")
		rule.Meta[key] = val
		i++
	}
	return i
}

func parseStringsSection(lines []string, i int, rule *YaraRule) int {
	for i < len(lines) {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			i++
			continue
		}
		if line == "meta:" || line == "condition:" || line == "}" {
			return i
		}

		// Parse: $identifier = "text string" [modifiers]
		// Parse: $identifier = { hex pattern }
		eqIdx := strings.Index(line, "=")
		if eqIdx < 0 {
			i++
			continue
		}
		id := strings.TrimSpace(line[:eqIdx])
		val := strings.TrimSpace(line[eqIdx+1:])

		ys := YaraString{ID: id}

		if strings.HasPrefix(val, "{") {
			// Hex pattern - may span multiple lines
			hexStr := val
			if !strings.Contains(hexStr, "}") {
				// Multi-line hex pattern
				i++
				for i < len(lines) {
					hexStr += " " + strings.TrimSpace(lines[i])
					if strings.Contains(lines[i], "}") {
						break
					}
					i++
				}
			}
			// Extract content between braces
			start := strings.Index(hexStr, "{")
			end := strings.Index(hexStr, "}")
			if start >= 0 && end > start {
				hexContent := strings.TrimSpace(hexStr[start+1 : end])
				pattern, mask := parseHexPattern(hexContent)
				ys.Pattern = pattern
				ys.HexMask = mask
				ys.IsHex = true
			}
		} else if strings.HasPrefix(val, "\"") {
			// Text string
			// Find closing quote (handle escaped quotes)
			content, rest := extractQuotedString(val)
			ys.Pattern = []byte(content)

			// Check for modifiers
			if strings.Contains(rest, "nocase") {
				ys.NoCase = true
			}
		}

		if len(ys.Pattern) > 0 || ys.IsHex {
			rule.Strings = append(rule.Strings, ys)
		}

		i++
	}
	return i
}

func parseConditionSection(lines []string, i int, rule *YaraRule) int {
	var condParts []string
	for i < len(lines) {
		line := strings.TrimSpace(lines[i])
		if line == "}" {
			break
		}
		if line != "" {
			condParts = append(condParts, line)
		}
		i++
	}
	rule.Condition = strings.Join(condParts, " ")
	return i
}

// parseHexPattern parses a YARA hex string like "4D 5A ?? 00 03"
// and returns the pattern bytes and a mask (0xFF=exact, 0x00=wildcard).
func parseHexPattern(s string) (pattern []byte, mask []byte) {
	tokens := strings.Fields(s)
	for _, tok := range tokens {
		if tok == "??" {
			pattern = append(pattern, 0x00)
			mask = append(mask, 0x00) // wildcard
		} else {
			b, err := hex.DecodeString(tok)
			if err != nil || len(b) != 1 {
				continue
			}
			pattern = append(pattern, b[0])
			mask = append(mask, 0xFF) // exact match
		}
	}
	return
}

// extractQuotedString extracts the content from a quoted string like `"hello" nocase`
// and returns the unescaped content and any remaining text after the closing quote.
func extractQuotedString(s string) (content string, rest string) {
	if len(s) == 0 || s[0] != '"' {
		return "", s
	}
	s = s[1:] // skip opening quote

	var buf strings.Builder
	i := 0
	for i < len(s) {
		if s[i] == '\\' && i+1 < len(s) {
			switch s[i+1] {
			case '"':
				buf.WriteByte('"')
			case '\\':
				buf.WriteByte('\\')
			case 'n':
				buf.WriteByte('\n')
			case 'r':
				buf.WriteByte('\r')
			case 't':
				buf.WriteByte('\t')
			default:
				buf.WriteByte(s[i+1])
			}
			i += 2
			continue
		}
		if s[i] == '"' {
			rest = s[i+1:]
			return buf.String(), strings.TrimSpace(rest)
		}
		buf.WriteByte(s[i])
		i++
	}
	return buf.String(), ""
}
