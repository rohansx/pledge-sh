package caddy

import (
	"bytes"
	"encoding/json"
	"io"
	"strconv"
)

// jsonValue is a string value in a JSON document with its byte range
// (including the quotes).
type jsonValue struct {
	value      string
	start, end int
	set        bool
}

// jsonPolicy is one entry of apps.http.servers.<name>.tls_connection_policies.
type jsonPolicy struct {
	server     string
	index      int
	start      int // offset of the policy object
	hasCurves  bool
	curves     []string
	cStart     int // byte range of the curves array
	cEnd       int
	protoMin   jsonValue
	protoMax   jsonValue
	firstKeyAt int
}

// scanJSON walks a Caddy JSON config and returns its TLS connection policies.
func scanJSON(data []byte) ([]jsonPolicy, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	var out []jsonPolicy
	var cur *jsonPolicy
	var walk func(path []string) error
	walk = func(path []string) error {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		d, isDelim := t.(json.Delim)
		n := len(path)
		inPolicy := n >= 6 && path[0] == "apps" && path[1] == "http" && path[2] == "servers" && path[4] == "tls_connection_policies"
		if !isDelim {
			if s, ok := t.(string); ok && cur != nil && inPolicy && n == 7 {
				end := int(dec.InputOffset())
				q := strconv.Quote(s)
				v := jsonValue{value: s, start: end - len(q), end: end, set: true}
				if v.start < 0 || string(data[v.start:end]) != q {
					v.set = false
				}
				switch path[6] {
				case "protocol_min":
					cur.protoMin = v
				case "protocol_max":
					cur.protoMax = v
				}
			}
			return nil
		}
		start := int(dec.InputOffset()) - 1
		switch d {
		case '{':
			isPolicy := inPolicy && n == 6
			if isPolicy {
				idx, _ := strconv.Atoi(path[5])
				out = append(out, jsonPolicy{server: path[3], index: idx, start: start})
				cur = &out[len(out)-1]
			}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return err
				}
				key, _ := kt.(string)
				if err := walk(append(append([]string{}, path...), key)); err != nil {
					return err
				}
			}
			if _, err := dec.Token(); err != nil {
				return err
			}
			if isPolicy {
				cur = nil
			}
		case '[':
			isCurves := cur != nil && inPolicy && n == 7 && path[6] == "curves"
			for i := 0; dec.More(); i++ {
				if isCurves {
					var s string
					if err := dec.Decode(&s); err != nil {
						return err
					}
					cur.curves = append(cur.curves, s)
					continue
				}
				if err := walk(append(append([]string{}, path...), strconv.Itoa(i))); err != nil {
					return err
				}
			}
			if _, err := dec.Token(); err != nil {
				return err
			}
			if isCurves {
				cur.hasCurves, cur.cStart, cur.cEnd = true, start, int(dec.InputOffset())
			}
		}
		return nil
	}
	if err := walk(nil); err != nil && err != io.EOF {
		return nil, err
	}
	return out, nil
}
