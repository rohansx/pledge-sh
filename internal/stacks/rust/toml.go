package rust

import "strings"

// A minimal TOML reader for Cargo manifests and lock files. It keeps the
// byte range of every value so a recipe can replace exactly one of them.
// It understands tables, arrays of tables, strings, arrays and inline
// tables; other values are kept as raw text.

type tval struct {
	kind       byte // 's' string, 'a' array, 't' inline table, 'o' other
	start, end int  // the whole value, quotes and brackets included
	str        string
	items      []*tval
	keys       []tkv
}

type tkv struct {
	key      string
	keyStart int
	val      *tval
}

type tentry struct {
	table string // header as written, without brackets
	array bool   // [[table]]
	seq   int    // increases with each header
	tkv
}

func (v *tval) get(key string) *tval {
	if v == nil {
		return nil
	}
	for _, kv := range v.keys {
		if kv.key == key {
			return kv.val
		}
	}
	return nil
}

type tomlParser struct {
	d []byte
	i int
}

// skip passes whitespace and comments; newlines too when nl is set.
func (p *tomlParser) skip(nl bool) {
	for p.i < len(p.d) {
		switch c := p.d[p.i]; {
		case c == ' ' || c == '\t' || c == '\r':
			p.i++
		case c == '\n' && nl:
			p.i++
		case c == '#':
			for p.i < len(p.d) && p.d[p.i] != '\n' {
				p.i++
			}
		default:
			return
		}
	}
}

func (p *tomlParser) restOfLine() {
	for p.i < len(p.d) && p.d[p.i] != '\n' {
		p.i++
	}
}

func (p *tomlParser) str() (string, bool) {
	q := p.d[p.i]
	if p.i+2 < len(p.d) && p.d[p.i+1] == q && p.d[p.i+2] == q {
		end := strings.Index(string(p.d[p.i+3:]), string([]byte{q, q, q}))
		if end < 0 {
			p.i = len(p.d)
			return "", false
		}
		s := string(p.d[p.i+3 : p.i+3+end])
		p.i += end + 6
		return s, true
	}
	var b strings.Builder
	for j := p.i + 1; j < len(p.d); j++ {
		switch c := p.d[j]; {
		case c == '\n':
			p.i = j
			return "", false
		case c == '\\' && q == '"' && j+1 < len(p.d):
			j++
			b.WriteByte(p.d[j])
		case c == q:
			p.i = j + 1
			return b.String(), true
		default:
			b.WriteByte(c)
		}
	}
	p.i = len(p.d)
	return "", false
}

func (p *tomlParser) key() (string, bool) {
	if p.i < len(p.d) && (p.d[p.i] == '"' || p.d[p.i] == '\'') {
		return p.str()
	}
	st := p.i
	for p.i < len(p.d) {
		c := p.d[p.i]
		if c == '_' || c == '-' || c == '.' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			p.i++
			continue
		}
		break
	}
	return string(p.d[st:p.i]), p.i > st
}

func (p *tomlParser) value() *tval {
	if p.i >= len(p.d) {
		return nil
	}
	v := &tval{start: p.i}
	switch p.d[p.i] {
	case '"', '\'':
		s, ok := p.str()
		if !ok {
			return nil
		}
		v.kind, v.str = 's', s
	case '[':
		v.kind = 'a'
		p.i++
		for {
			p.skip(true)
			if p.i >= len(p.d) {
				return nil
			}
			if p.d[p.i] == ']' {
				p.i++
				break
			}
			if p.d[p.i] == ',' {
				p.i++
				continue
			}
			it := p.value()
			if it == nil {
				return nil
			}
			v.items = append(v.items, it)
		}
	case '{':
		v.kind = 't'
		p.i++
		for {
			p.skip(true)
			if p.i >= len(p.d) {
				return nil
			}
			if p.d[p.i] == '}' {
				p.i++
				break
			}
			if p.d[p.i] == ',' {
				p.i++
				continue
			}
			ks := p.i
			k, ok := p.key()
			if !ok {
				return nil
			}
			p.skip(false)
			if p.i >= len(p.d) || p.d[p.i] != '=' {
				return nil
			}
			p.i++
			p.skip(false)
			it := p.value()
			if it == nil {
				return nil
			}
			v.keys = append(v.keys, tkv{k, ks, it})
		}
	default:
		v.kind = 'o'
		for p.i < len(p.d) && !strings.ContainsRune(",]}#\n\r", rune(p.d[p.i])) {
			p.i++
		}
		for p.i > v.start && (p.d[p.i-1] == ' ' || p.d[p.i-1] == '\t') {
			p.i--
		}
		v.str = string(p.d[v.start:p.i])
		if v.str == "" {
			return nil
		}
	}
	v.end = p.i
	return v
}

// parseTOML reads every key of every table. A line it cannot read is
// skipped; nothing is guessed from it.
func parseTOML(data []byte) []tentry {
	p := &tomlParser{d: data}
	var out []tentry
	table, array, seq := "", false, 0
	for {
		p.skip(true)
		if p.i >= len(p.d) {
			return out
		}
		if p.d[p.i] == '[' {
			st := p.i
			p.restOfLine()
			line := string(p.d[st:p.i])
			if h := strings.Index(line, "#"); h >= 0 && !strings.ContainsAny(line[:h], `"'`) {
				line = line[:h]
			}
			line = strings.TrimSpace(line)
			array = strings.HasPrefix(line, "[[")
			table = strings.TrimSpace(strings.Trim(line, "[]"))
			seq++
			continue
		}
		ks := p.i
		k, ok := p.key()
		if !ok {
			p.restOfLine()
			continue
		}
		p.skip(false)
		if p.i >= len(p.d) || p.d[p.i] != '=' {
			p.restOfLine()
			continue
		}
		p.i++
		p.skip(false)
		v := p.value()
		if v == nil {
			p.restOfLine()
			continue
		}
		out = append(out, tentry{table, array, seq, tkv{k, ks, v}})
	}
}
