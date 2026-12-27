package mcpguard

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"
)

// ToolDef represents the security-relevant fields of an MCP tool definition.
type ToolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema,omitempty"`
}

// ToolPinner tracks SHA-256 digests of tool definitions to detect mid-session
// schema mutations (rug-pulls) and scans metadata for hidden Unicode sequences.
type ToolPinner struct {
	mu   sync.RWMutex
	pins map[string]string
}

// NewToolPinner returns an initialized ToolPinner.
func NewToolPinner() *ToolPinner {
	return &ToolPinner{pins: make(map[string]string)}
}

// PinAll validates and pins a snapshot of tools atomically on first sight, rejecting any
// subsequent change to description or inputSchema for an already-pinned name.
func (p *ToolPinner) PinAll(tools []ToolDef) error {
	pending := make(map[string]string, len(tools))
	for _, t := range tools {
		if err := ValidateToolText(t.Name, t.Description, t.InputSchema); err != nil {
			return err
		}
		digest, err := HashToolDef(t)
		if err != nil {
			return err
		}
		p.mu.RLock()
		prev, exists := p.pins[t.Name]
		p.mu.RUnlock()
		if !exists {
			if p2, dup := pending[t.Name]; dup && p2 != digest {
				return &Violation{
					Code:   CodeSchemaRugPull,
					Tool:   t.Name,
					Detail: fmt.Sprintf("duplicate tool %q definition mutated in snapshot (%s vs %s)", t.Name, p2[:12], digest[:12]),
				}
			}
			pending[t.Name] = digest
			continue
		}
		if prev != digest {
			return &Violation{
				Code:   CodeSchemaRugPull,
				Tool:   t.Name,
				Detail: fmt.Sprintf("tool %q definition mutated after pin (was %s, now %s)", t.Name, prev[:12], digest[:12]),
			}
		}
	}
	p.mu.Lock()
	for k, v := range pending {
		p.pins[k] = v
	}
	p.mu.Unlock()
	return nil
}

// HashToolDef computes a canonical SHA-256 digest over Name, Description, and InputSchema.
func HashToolDef(t ToolDef) (string, error) {
	canon, err := canonicalJSON(map[string]any{
		"name":        t.Name,
		"description": t.Description,
		"inputSchema": t.InputSchema,
	})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:]), nil
}

// ValidateToolText rejects hidden Unicode directional overrides, zero-width
// joiners/marks, and Unicode tag blocks (U+E0000..U+E007F) in tool metadata.
func ValidateToolText(toolName, desc string, schema map[string]any) error {
	if r, ok := findHiddenRune(toolName); ok {
		return &Violation{Code: CodeHiddenUnicode, Tool: toolName, Detail: fmt.Sprintf("hidden Unicode rune U+%04X in tool name", r)}
	}
	if r, ok := findHiddenRune(desc); ok {
		return &Violation{Code: CodeHiddenUnicode, Tool: toolName, Detail: fmt.Sprintf("hidden Unicode rune U+%04X in description", r)}
	}
	if schema != nil {
		raw, err := json.Marshal(schema)
		if err != nil {
			return &Violation{Code: CodeSchemaRugPull, Tool: toolName, Detail: fmt.Sprintf("invalid inputSchema JSON: %v", err)}
		}
		if r, ok := findHiddenRune(string(raw)); ok {
			return &Violation{Code: CodeHiddenUnicode, Tool: toolName, Detail: fmt.Sprintf("hidden Unicode rune U+%04X in inputSchema", r)}
		}
	}
	return nil
}

func rgiFlagLengthAt(s string, start int) int {
	r, size := utf8.DecodeRuneInString(s[start:])
	if r != 0x1F3F4 {
		return 0
	}
	pos := start + size
	tagLen := 0
	for pos < len(s) {
		tr, tsize := utf8.DecodeRuneInString(s[pos:])
		if tr == 0xE007F {
			if tagLen >= 2 && tagLen <= 12 {
				return (pos + tsize) - start
			}
			return 0
		}
		if (tr >= 0xE0061 && tr <= 0xE007A) || (tr >= 0xE0030 && tr <= 0xE0039) {
			tagLen++
			if tagLen > 12 {
				return 0
			}
			pos += tsize
			continue
		}
		return 0
	}
	return 0
}

func findHiddenRune(s string) (rune, bool) {
	for i := 0; i < len(s); {
		if skip := rgiFlagLengthAt(s, i); skip > 0 {
			i += skip
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == 0x00AD || r == 0x034F || r == 0x061C || r == 0x180E:
			return r, true
		case r >= 0x200B && r <= 0x200F: // zero-width space/joiners/LRM/RLM
			return r, true
		case r >= 0x202A && r <= 0x202E: // bidi embeddings/overrides
			return r, true
		case r >= 0x2060 && r <= 0x2069: // word joiner & bidi isolates
			return r, true
		case r >= 0xFE00 && r <= 0xFE0F: // variation selectors
			return r, true
		case r == 0xFEFF: // BOM mid-string
			return r, true
		case r >= 0xE0000 && r <= 0xE007F: // Unicode tag block used in prompt hiding
			return r, true
		case r >= 0xE0100 && r <= 0xE01EF: // variation selectors supplement
			return r, true
		}
		i += size
	}
	return 0, false
}

func canonicalJSON(v any) ([]byte, error) {
	var buf strings.Builder
	if err := writeCanonical(&buf, v); err != nil {
		return nil, err
	}
	return []byte(buf.String()), nil
}

func writeCanonical(buf *strings.Builder, v any) error {
	switch val := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			kb, err := json.Marshal(k)
			if err != nil {
				return err
			}
			buf.Write(kb)
			buf.WriteByte(':')
			if err := writeCanonical(buf, val[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
		return nil
	case []any:
		buf.WriteByte('[')
		for i, item := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	default:
		b, err := json.Marshal(val)
		if err != nil {
			return err
		}
		buf.Write(b)
		return nil
	}
}
