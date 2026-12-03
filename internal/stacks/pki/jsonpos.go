package pki

import (
	"errors"
	"strconv"
)

// jv is a JSON value with the byte range it occupies, so an edit can
// replace exactly that range. For strings the range is the content between
// the quotes.
type jv struct {
	kind       byte // 'o' object, 'a' array, 's' string, 'n' number, 'l' literal
	start, end int
	str        string
	keys       []string
	vals       []*jv
	keyPos     []int // offset of each key's opening quote
}

func (v *jv) get(key string) *jv {
	if v == nil || v.kind != 'o' {
		return nil
	}
	for i, k := range v.keys {
		if k == key {
			return v.vals[i]
		}
	}
	return nil
}

func (v *jv) text() string {
	if v == nil {
		return ""
	}
	return v.str
}

func (v *jv) int() (int, bool) {
	if v == nil || (v.kind != 'n' && v.kind != 's') {
		return 0, false
	}
	n, err := strconv.Atoi(v.str)
	return n, err == nil
}

// walk visits every object in the document with the key path leading to it.
func (v *jv) walk(path []string, fn func(path []string, obj *jv)) {
	if v == nil {
		return
	}
	switch v.kind {
	case 'o':
		fn(path, v)
		for i, c := range v.vals {
			c.walk(append(append([]string{}, path...), v.keys[i]), fn)
		}
	case 'a':
		for _, c := range v.vals {
			c.walk(append(append([]string{}, path...), "[]"), fn)
		}
	}
}

type jsonParser struct {
	data []byte
	pos  int
}

var errJSON = errors.New("pki: not valid JSON")

func parseJSON(data []byte) (*jv, error) {
	p := &jsonParser{data: data}
	v, err := p.value(0)
	if err != nil {
		return nil, err
	}
	p.space()
	if p.pos != len(data) {
		return nil, errJSON
	}
	return v, nil
}

func (p *jsonParser) space() {
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case ' ', '\t', '\r', '\n':
			p.pos++
		default:
			return
		}
	}
}

func (p *jsonParser) value(depth int) (*jv, error) {
	p.space()
	if p.pos >= len(p.data) || depth > 64 {
		return nil, errJSON
	}
	switch c := p.data[p.pos]; {
	case c == '{':
		v := &jv{kind: 'o', start: p.pos}
		p.pos++
		for {
			p.space()
			if p.pos < len(p.data) && p.data[p.pos] == '}' && len(v.keys) == 0 {
				break
			}
			if p.pos >= len(p.data) || p.data[p.pos] != '"' {
				return nil, errJSON
			}
			kp := p.pos
			k, err := p.string()
			if err != nil {
				return nil, err
			}
			p.space()
			if p.pos >= len(p.data) || p.data[p.pos] != ':' {
				return nil, errJSON
			}
			p.pos++
			val, err := p.value(depth + 1)
			if err != nil {
				return nil, err
			}
			v.keys, v.vals, v.keyPos = append(v.keys, k.str), append(v.vals, val), append(v.keyPos, kp)
			p.space()
			if p.pos < len(p.data) && p.data[p.pos] == ',' {
				p.pos++
				continue
			}
			break
		}
		if p.pos >= len(p.data) || p.data[p.pos] != '}' {
			return nil, errJSON
		}
		p.pos++
		v.end = p.pos
		return v, nil
	case c == '[':
		v := &jv{kind: 'a', start: p.pos}
		p.pos++
		for {
			p.space()
			if p.pos < len(p.data) && p.data[p.pos] == ']' && len(v.vals) == 0 {
				break
			}
			val, err := p.value(depth + 1)
			if err != nil {
				return nil, err
			}
			v.vals = append(v.vals, val)
			p.space()
			if p.pos < len(p.data) && p.data[p.pos] == ',' {
				p.pos++
				continue
			}
			break
		}
		if p.pos >= len(p.data) || p.data[p.pos] != ']' {
			return nil, errJSON
		}
		p.pos++
		v.end = p.pos
		return v, nil
	case c == '"':
		return p.string()
	default:
		start := p.pos
		for p.pos < len(p.data) {
			c := p.data[p.pos]
			if c == ',' || c == '}' || c == ']' || c == ' ' || c == '\n' || c == '\r' || c == '\t' {
				break
			}
			p.pos++
		}
		if p.pos == start {
			return nil, errJSON
		}
		s := string(p.data[start:p.pos])
		kind := byte('l')
		if _, err := strconv.ParseFloat(s, 64); err == nil {
			kind = 'n'
		} else if s != "true" && s != "false" && s != "null" {
			return nil, errJSON
		}
		return &jv{kind: kind, start: start, end: p.pos, str: s}, nil
	}
}

func (p *jsonParser) string() (*jv, error) {
	p.pos++ // opening quote
	start := p.pos
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case '\\':
			p.pos += 2
		case '"':
			v := &jv{kind: 's', start: start, end: p.pos, str: string(p.data[start:p.pos])}
			p.pos++
			return v, nil
		case '\n':
			return nil, errJSON
		default:
			p.pos++
		}
	}
	return nil, errJSON
}
