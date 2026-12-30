package quarantine

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/saintose1/plugin-guard/internal/analyzer"
	"github.com/saintose1/plugin-guard/internal/model"
)

// Mask comments and trailing commas without shifting offsets in the original JSONC.
func mask(src []byte) ([]byte, error) {
	b := bytes.Clone(src)
	if bytes.HasPrefix(b, []byte{0xef, 0xbb, 0xbf}) {
		copy(b, "   ")
	}
	quoted := false
	last := -1
	for i := 0; i < len(b); i++ {
		if quoted {
			if b[i] == '\\' {
				i++
			} else if b[i] == '"' {
				quoted = false
			}
			continue
		}
		switch b[i] {
		case '"':
			quoted = true
		case ' ', '\r', '\n', '\t':
			continue
		case '/':
			if i+1 == len(b) {
				return nil, errors.New("invalid comment")
			}
			end := i
			switch b[i+1] {
			case '/':
				for end < len(b) && b[end] != '\n' {
					end++
				}
			case '*':
				j := bytes.Index(b[i+2:], []byte("*/"))
				if j < 0 {
					return nil, errors.New("unclosed comment")
				}
				end = i + j + 4
			default:
				return nil, errors.New("invalid JSONC")
			}
			for ; i < end; i++ {
				b[i] = ' '
			}
			i--
			continue
		case ']', '}':
			if last >= 0 && b[last] == ',' {
				b[last] = ' '
			}
		}
		last = i
	}
	if !json.Valid(b) {
		return nil, errors.New("invalid JSON configuration")
	}
	return b, nil
}

type editor struct {
	a       model.Artifact
	kind    string
	removed int
}

func edit(src []byte, kind string, a model.Artifact) ([]byte, int, error) {
	clean, err := mask(src)
	if err != nil {
		return nil, 0, err
	}
	if (bytes.TrimSpace(clean)[0] == '[') != (kind == "registry") {
		return nil, 0, errors.New("invalid configuration structure")
	}
	e := editor{a: a, kind: kind}
	result, _, err := e.walk(src, clean, "root")
	if err == nil {
		_, err = mask(result)
	}
	return result, e.removed, err
}

func (e *editor) drop(raw []byte, role string) (bool, error) {
	switch role {
	case "registry":
		var entry struct {
			Identifier       struct{ ID string }
			RelativeLocation string
			Location         struct{ Path string }
		}
		if err := json.Unmarshal(raw, &entry); err != nil {
			return false, err
		}
		loc := entry.RelativeLocation
		if loc == "" {
			loc = entry.Location.Path
		}
		if loc != "" {
			return strings.EqualFold(filepath.Base(loc), filepath.Base(e.a.InstallPath)), nil
		}
		return entry.Identifier.ID != "" && strings.EqualFold(entry.Identifier.ID, e.a.Publisher+"."+e.a.Name), nil
	case "task":
		var t struct {
			Command    json.RawMessage
			RunOptions struct{ RunOn string }
		}
		if err := json.Unmarshal(raw, &t); err != nil {
			return false, err
		}
		return t.RunOptions.RunOn == "folderOpen" && len(t.Command) > 0 && string(t.Command) != "null" && string(t.Command) != "\"\"", nil
	case "hook":
		var h struct{ Command string }
		if err := json.Unmarshal(raw, &h); err != nil {
			return false, err
		}
		return analyzer.DangerousHook(h.Command), nil
	}
	return false, nil
}

// Keep untouched values byte-for-byte, including whitespace, numbers and comments.
func (e *editor) walk(src, clean []byte, role string) ([]byte, bool, error) {
	dec := json.NewDecoder(bytes.NewReader(clean))
	first, err := dec.Token()
	if err != nil {
		return nil, false, err
	}
	array := first == json.Delim('[')
	if !array && first != json.Delim('{') {
		return nil, false, fmt.Errorf("expected container at %s", role)
	}
	var out bytes.Buffer
	last := 0
	kept := 0
	removed := false
	for dec.More() {
		key := ""
		if !array {
			tok, err := dec.Token()
			if err != nil {
				return nil, false, err
			}
			key = tok.(string)
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, false, err
		}
		end := int(dec.InputOffset())
		start := end - len(raw)
		next := ""
		switch {
		case array && role == "root" && e.kind == "registry":
			next = "registry"
		case role == "root" && e.kind == "tasks" && key == "tasks":
			next = "tasks"
		case role == "tasks" && array:
			next = "task"
		case role == "root" && e.kind == "hooks" && key == "hooks":
			next = "events"
		case role == "events" && !array:
			next = "hooks"
		case role == "hooks" && array:
			next = "hook"
		case role == "hook" && key == "hooks":
			next = "hooks"
		}
		drop, err := e.drop(raw, next)
		if err != nil {
			return nil, false, err
		}
		value := src[start:end]
		if !drop && (next == "events" || next == "hooks" || next == "tasks" || next == "hook") {
			value, drop, err = e.walk(value, raw, next)
			if err != nil {
				return nil, false, err
			}
		}
		if drop && array {
			e.removed++
			if kept == 0 && last == 0 {
				out.Write(src[:start])
			}
			removed = true
			last = end
			continue
		}
		prefix := src[last:start]
		if removed && kept == 0 {
			comma := bytes.IndexByte(clean[last:start], ',')
			if comma >= 0 {
				prefix = prefix[comma+1:]
			}
		}
		out.Write(prefix)
		out.Write(value)
		last = end
		kept++
		removed = false
	}
	if removed && kept == 0 {
		close := bytes.LastIndexByte(clean, ']')
		out.Write(src[close:])
	} else {
		out.Write(src[last:])
	}
	return out.Bytes(), false, nil
}
