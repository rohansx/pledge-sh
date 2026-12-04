package gcp

// A reader for the part of shell syntax that matters here: commands, their
// words, and the byte range of each word. It follows continuation lines,
// quotes and comments, and marks words that contain an expansion. It does
// not evaluate anything.

import (
	"strings"

	"github.com/pledge-dev/pledge/internal/tfhcl"
)

type shWord struct {
	text       string // with quotes removed
	start, end int
	line       int
	plain      bool // written with no quotes or escapes: text is the bytes
	dynamic    bool // contains $ or a backquote
}

func shCommands(data []byte) [][]shWord {
	var cmds [][]shWord
	var cur []shWord
	flush := func() {
		if len(cur) > 0 {
			cmds = append(cmds, cur)
		}
		cur = nil
	}
	line := 1
	for i := 0; i < len(data); {
		c := data[i]
		switch {
		case c == '\\' && i+1 < len(data) && data[i+1] == '\n':
			i, line = i+2, line+1
		case c == '\n':
			flush()
			i, line = i+1, line+1
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case c == ';' || c == '&' || c == '|' || c == '(' || c == ')' || c == '{' || c == '}':
			flush()
			i++
		case c == '#':
			for i < len(data) && data[i] != '\n' {
				i++
			}
		default:
			w := shWord{start: i, line: line, plain: true}
			var sb strings.Builder
		word:
			for i < len(data) {
				switch c := data[i]; {
				case c == '\\' && i+1 < len(data) && data[i+1] == '\n':
					break word
				case c == '\\' && i+1 < len(data):
					w.plain = false
					sb.WriteByte(data[i+1])
					i += 2
				case c == '\'' || c == '"':
					w.plain = false
					i++
					for i < len(data) && data[i] != c {
						if data[i] == '\n' {
							line++
						}
						if c == '"' && (data[i] == '$' || data[i] == '`') {
							w.dynamic = true
						}
						if c == '"' && data[i] == '\\' && i+1 < len(data) {
							i++
						}
						sb.WriteByte(data[i])
						i++
					}
					i++
				case c == '$' || c == '`':
					w.dynamic = true
					sb.WriteByte(c)
					i++
				case strings.IndexByte(" \t\r\n;&|()", c) >= 0:
					break word
				default:
					sb.WriteByte(c)
					i++
				}
			}
			w.text, w.end = sb.String(), min(i, len(data))
			cur = append(cur, w)
		}
	}
	flush()
	return cmds
}

// shCommand is one `gcloud compute ssl-policies create|update`.
type shCommand struct {
	verb    string
	name    shWord
	nameEnd int // where a flag can be added: just after the policy name
}

// Flags of `ssl-policies create` and `update` that take a value. [gcloud]
var shValueFlags = map[string]bool{"--profile": true, "--min-tls-version": true, PQFlag: true, "--custom-features": true,
	"--description": true, "--region": true, "--project": true, "--format": true, "--account": true, "--configuration": true}

func scanScript(rel string, data []byte) []*site {
	if !strings.Contains(string(data), "ssl-policies") {
		return nil
	}
	var sites []*site
	seen := map[string]int{}
	for _, words := range shCommands(data) {
		// The command must be gcloud itself (after sudo or VAR=value), not
		// an argument of another command such as echo.
		i := 0
		for i < len(words) && (words[i].text == "sudo" || (words[i].plain && strings.Contains(words[i].text, "=") && !strings.HasPrefix(words[i].text, "-"))) {
			i++
		}
		if i >= len(words) || words[i].text != "gcloud" {
			continue
		}
		rest := words[i+1:]
		if len(rest) > 0 && (rest[0].text == "beta" || rest[0].text == "alpha") {
			rest = rest[1:]
		}
		if len(rest) < 3 || rest[0].text != "compute" || rest[1].text != "ssl-policies" || (rest[2].text != "create" && rest[2].text != "update") {
			continue
		}
		cmd := &shCommand{verb: rest[2].text}
		flags := map[string]shWord{}
		valueStart := map[string]int{}
		args := rest[3:]
		for j := 0; j < len(args); j++ {
			w := args[j]
			switch {
			case strings.HasPrefix(w.text, "--") && strings.Contains(w.text, "="):
				k, v, _ := strings.Cut(w.text, "=")
				vw := w
				vw.text = v
				flags[k], valueStart[k] = vw, w.start+len(k)+1
			case strings.HasPrefix(w.text, "--") && shValueFlags[w.text] && j+1 < len(args):
				flags[w.text], valueStart[w.text] = args[j+1], args[j+1].start
				j++
			case strings.HasPrefix(w.text, "-"):
			case cmd.name.text == "":
				cmd.name, cmd.nameEnd = w, w.end
			}
		}
		pq, hasPQ := flags[PQFlag]
		if cmd.name.text == "" || (cmd.verb == "update" && !hasPQ) {
			// An update that does not mention the setting leaves it as it is.
			continue
		}
		key := "sh/" + cmd.verb + "/" + cmd.name.text
		seen[key]++
		if seen[key] > 1 {
			key += "#" + string(rune('0'+seen[key]))
		}
		s := &site{rel: rel, sh: cmd, ep: newEndpoint(rel, key, "gcloud ssl-policy "+cmd.name.text, "gcloud", cmd.name.line)}
		if p, ok := flags["--profile"]; ok && !p.dynamic {
			s.ep.Attrs["profile"] = p.text
		}
		if m, ok := flags["--min-tls-version"]; ok && !m.dynamic {
			s.ep.MinTLS = minTLS(m.text)
		}
		if hasPQ {
			s.ep.Line = pq.line
			switch {
			case pq.dynamic:
				s.unresolved = "the value of " + PQFlag + " on line " + itoa(pq.line) + " of " + rel + " is set by the shell when the script runs"
				s.expr = pq.text
			case !pq.plain:
				// Quoted in a way this reader does not rewrite: report, never edit.
				s.ep.Attrs["pq"] = pq.text
			default:
				s.ep.Attrs["pq"] = pq.text
				s.lit = &tfhcl.Lit{File: rel, Start: valueStart[PQFlag], End: pq.end, Line: pq.line, Value: pq.text}
			}
		}
		sites = append(sites, s)
	}
	return sites
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	s := ""
	for ; n > 0; n /= 10 {
		s = string(rune('0'+n%10)) + s
	}
	return s
}
