package audit

import (
	"sort"
	"strconv"
	"strings"
)

type parsedMCPServer struct {
	name    string
	command string
	args    []string
	url     string
	env     map[string]string
	headers map[string]string
}

// parseCodexTOML parses [mcp_servers.<name>] sections from OpenAI Codex CLI config.toml
// with zero external dependencies. Env and header values are retained in memory solely
// for offline secret/Unicode scanning and are always redacted in findings.
func parseCodexTOML(src string) map[string]parsedMCPServer {
	type rawEntry struct {
		name    string
		command string
		args    []string
		url     string
		env     map[string]string
		headers map[string]string
	}

	entries := make(map[string]*rawEntry)
	normalized := strings.ReplaceAll(src, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")

	var curName string
	var curSub string // "", "env", "headers"
	var pendingKey string
	var pendingBuf strings.Builder
	inMultilineArr := false

	getOrCreate := func(name string) *rawEntry {
		if e, ok := entries[name]; ok {
			return e
		}
		e := &rawEntry{
			name:    name,
			env:     make(map[string]string),
			headers: make(map[string]string),
		}
		entries[name] = e
		return e
	}

	applyKV := func(key, rawVal string) {
		if curName == "" {
			return
		}
		e := getOrCreate(curName)
		if curSub == "env" {
			k := unquoteTOML(key)
			if k != "" {
				e.env[k] = unquoteTOML(rawVal)
			}
			return
		}
		if curSub == "headers" {
			k := unquoteTOML(key)
			if k != "" {
				e.headers[k] = unquoteTOML(rawVal)
			}
			return
		}
		switch key {
		case "command":
			e.command = strings.TrimSpace(unquoteTOML(rawVal))
		case "url", "serverUrl", "httpUrl", "endpoint":
			e.url = strings.TrimSpace(unquoteTOML(rawVal))
		case "args":
			e.args = parseTOMLArray(rawVal)
		case "env":
			for k, v := range parseTOMLInlineTable(rawVal) {
				e.env[k] = v
			}
		case "http_headers", "headers":
			for k, v := range parseTOMLInlineTable(rawVal) {
				e.headers[k] = v
			}
		default:
			if strings.HasPrefix(key, "env.") {
				if sub := unquoteTOML(strings.TrimPrefix(key, "env.")); sub != "" {
					e.env[sub] = unquoteTOML(rawVal)
				}
			} else if strings.HasPrefix(key, "headers.") {
				if sub := unquoteTOML(strings.TrimPrefix(key, "headers.")); sub != "" {
					e.headers[sub] = unquoteTOML(rawVal)
				}
			} else if strings.HasPrefix(key, "http_headers.") {
				if sub := unquoteTOML(strings.TrimPrefix(key, "http_headers.")); sub != "" {
					e.headers[sub] = unquoteTOML(rawVal)
				}
			}
		}
	}

	for _, rawLine := range lines {
		clean := strings.TrimSpace(stripTOMLComment(rawLine))
		if clean == "" {
			continue
		}
		if inMultilineArr {
			pendingBuf.WriteByte(' ')
			pendingBuf.WriteString(clean)
			if hasUnquotedChar(clean, ']') {
				inMultilineArr = false
				applyKV(pendingKey, pendingBuf.String())
				pendingKey = ""
				pendingBuf.Reset()
			}
			continue
		}
		if strings.HasPrefix(clean, "[") && strings.HasSuffix(clean, "]") {
			sec := strings.TrimSpace(clean[1 : len(clean)-1])
			curName = ""
			curSub = ""
			if strings.HasPrefix(sec, "mcp_servers.") {
				rest := strings.TrimPrefix(sec, "mcp_servers.")
				parts := splitTOMLPath(rest)
				if len(parts) == 1 {
					curName = strings.TrimSpace(parts[0])
					if curName != "" {
						getOrCreate(curName)
					}
				} else if len(parts) == 2 && (parts[1] == "env" || parts[1] == "headers" || parts[1] == "http_headers") {
					curName = strings.TrimSpace(parts[0])
					if curName != "" {
						getOrCreate(curName)
						if parts[1] == "env" {
							curSub = "env"
						} else {
							curSub = "headers"
						}
					}
				}
			}
			continue
		}
		if curName == "" {
			continue
		}
		eq := strings.IndexByte(clean, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(clean[:eq])
		if strings.ContainsAny(key, `"'`) && !strings.ContainsRune(key, '.') {
			key = unquoteTOML(key)
		}
		val := strings.TrimSpace(clean[eq+1:])
		if strings.HasPrefix(val, "[") && !hasUnquotedChar(val[1:], ']') {
			inMultilineArr = true
			pendingKey = key
			pendingBuf.Reset()
			pendingBuf.WriteString(val)
			continue
		}
		applyKV(key, val)
	}

	keys := make([]string, 0, len(entries))
	for k := range entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	out := make(map[string]parsedMCPServer, len(entries))
	for _, name := range keys {
		e := entries[name]
		out[name] = parsedMCPServer{
			name:    e.name,
			command: e.command,
			args:    e.args,
			url:     e.url,
			env:     e.env,
			headers: e.headers,
		}
	}
	return out
}

func hasUnquotedChar(s string, target byte) bool {
	var quote byte
	var esc bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote == '"' {
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				quote = 0
			}
			continue
		}
		if quote == '\'' {
			if c == '\'' {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == target {
			return true
		}
	}
	return false
}

func splitTOMLPath(p string) []string {
	var parts []string
	var cur strings.Builder
	var quote byte
	var esc bool
	for i := 0; i < len(p); i++ {
		c := p[i]
		if quote != 0 {
			if quote == '"' && esc {
				cur.WriteByte(c)
				esc = false
			} else if quote == '"' && c == '\\' {
				esc = true
			} else if c == quote {
				quote = 0
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == '.' {
			if cur.Len() > 0 {
				parts = append(parts, strings.TrimSpace(cur.String()))
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		parts = append(parts, strings.TrimSpace(cur.String()))
	}
	return parts
}

func stripTOMLComment(line string) string {
	var quote byte
	var esc bool
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote == '"' {
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				quote = 0
			}
			continue
		}
		if quote == '\'' {
			if c == '\'' {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == '#' {
			return line[:i]
		}
	}
	return line
}

func parseTOMLArray(raw string) []string {
	t := strings.TrimSpace(raw)
	if !strings.HasPrefix(t, "[") || !strings.HasSuffix(t, "]") {
		return nil
	}
	inner := strings.TrimSpace(t[1 : len(t)-1])
	if inner == "" {
		return nil
	}
	var out []string
	var cur strings.Builder
	var quote byte
	var esc bool
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if quote != 0 {
			if quote == '"' && esc {
				esc = false
			} else if quote == '"' && c == '\\' {
				esc = true
			} else if c == quote {
				quote = 0
			}
			cur.WriteByte(c)
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			cur.WriteByte(c)
			continue
		}
		if c == ',' {
			if s := unquoteTOML(cur.String()); s != "" {
				out = append(out, s)
			}
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if s := unquoteTOML(cur.String()); s != "" {
		out = append(out, s)
	}
	return out
}

func parseTOMLInlineTable(raw string) map[string]string {
	t := strings.TrimSpace(raw)
	if !strings.HasPrefix(t, "{") || !strings.HasSuffix(t, "}") {
		return nil
	}
	inner := strings.TrimSpace(t[1 : len(t)-1])
	if inner == "" {
		return nil
	}
	out := make(map[string]string)
	var cur strings.Builder
	var quote byte
	var esc bool
	flush := func(part string) {
		if eq := strings.IndexByte(part, '='); eq > 0 {
			k := unquoteTOML(part[:eq])
			if k != "" {
				out[k] = unquoteTOML(part[eq+1:])
			}
		}
	}
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if quote != 0 {
			if quote == '"' && esc {
				esc = false
			} else if quote == '"' && c == '\\' {
				esc = true
			} else if c == quote {
				quote = 0
			}
			cur.WriteByte(c)
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			cur.WriteByte(c)
			continue
		}
		if c == ',' {
			flush(cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	flush(cur.String())
	return out
}

func unquoteTOML(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		if u, err := strconv.Unquote(s); err == nil {
			return u
		}
		return s[1 : len(s)-1]
	}
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return s[1 : len(s)-1]
	}
	return s
}
