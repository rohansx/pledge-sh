package python

import (
	"fmt"
	"path"
	"strings"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/image"
	"github.com/pledge-dev/pledge/internal/repo"
)

// cmdFlag is a uvicorn, gunicorn or hypercorn command line that serves TLS,
// with its --ssl-version flag when it has one.
type cmdFlag struct {
	server     string
	line       int    // where the command starts
	pinned     bool   // an --ssl-version flag allows one old version only
	value      string // the flag's value as written
	version    string // the single TLS version it pins
	start, end int    // byte range of flag and value
	flagLine   int
}

func isCommandFile(rel string) bool {
	b := strings.ToLower(path.Base(rel))
	return image.IsDockerfile(rel) || strings.HasSuffix(b, ".sh") || b == "procfile" || strings.HasSuffix(b, ".service") ||
		(strings.HasPrefix(b, "docker-compose") && (strings.HasSuffix(b, ".yml") || strings.HasSuffix(b, ".yaml")))
}

// sslVersions maps --ssl-version values to the one version they allow.
// uvicorn takes the integer value of an ssl.PROTOCOL_* constant; gunicorn
// also takes the constant's name.
var sslVersions = map[string]string{"3": "TLSv1", "4": "TLSv1.1", "5": "TLSv1.2",
	"TLSv1": "TLSv1", "TLSv1_1": "TLSv1.1", "TLSv1_2": "TLSv1.2",
	"PROTOCOL_TLSv1": "TLSv1", "PROTOCOL_TLSv1_1": "TLSv1.1", "PROTOCOL_TLSv1_2": "TLSv1.2"}

type word struct {
	text       string
	start, end int
}

// words splits a command line into arguments, dropping the quotes, commas
// and brackets of shell and exec-form syntax but keeping byte ranges.
func words(line string, base int) []word {
	var out []word
	i := 0
	for i < len(line) {
		if line[i] == ' ' || line[i] == '\t' || line[i] == '\n' || line[i] == '\r' {
			i++
			continue
		}
		j := i
		for j < len(line) && !strings.ContainsRune(" \t\r\n", rune(line[j])) {
			j++
		}
		s, e := i, j
		for s < e && (line[s] == '[' || line[s] == '(') {
			s++
		}
		for e > s && (line[e-1] == ',' || line[e-1] == ']' || line[e-1] == ')' || line[e-1] == ';') {
			e--
		}
		if e > s {
			out = append(out, word{strings.Trim(line[s:e], `"'`), base + s, base + e})
		}
		i = j
	}
	return out
}

// commandFlags finds the TLS server command lines of a file. Comment lines
// are skipped; a command continued with a backslash is one command.
func commandFlags(data []byte) []cmdFlag {
	var out []cmdFlag
	var cur *cmdFlag
	tls := false
	flush := func() {
		if cur != nil && tls {
			out = append(out, *cur)
		}
		cur, tls = nil, false
	}
	off := 0
	continued := false
	for n, line := range strings.SplitAfter(string(data), "\n") {
		base := off
		off += len(line)
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "#") {
			continue
		}
		if !continued {
			flush()
		}
		continued = strings.HasSuffix(trim, `\`)
		ws := words(line, base)
		for i, w := range ws {
			switch name := path.Base(w.text); name {
			case "uvicorn", "gunicorn", "hypercorn":
				flush()
				cur = &cmdFlag{server: name, line: n + 1}
				continue
			}
			if cur == nil {
				continue
			}
			flag, value, hasValue := strings.Cut(w.text, "=")
			switch flag {
			case "--ssl-keyfile", "--ssl-certfile", "--keyfile", "--certfile":
				tls = true
			case "--ssl-version":
				end := w.end
				if !hasValue && i+1 < len(ws) {
					value, end = ws[i+1].text, ws[i+1].end
				}
				if v, ok := sslVersions[value]; ok {
					cur.pinned, cur.value, cur.version = true, value, v
					cur.start, cur.end, cur.flagLine = w.start, end, n+1
				}
			}
		}
	}
	flush()
	return out
}

func commandSites(r *repo.Repo, rel string) []*site {
	data, err := r.Read(rel)
	if err != nil {
		return nil
	}
	var sites []*site
	for i, f := range commandFlags(data) {
		s := &site{kind: kCommand, cmd: f, src: &source{rel: rel, data: data}}
		s.base(fmt.Sprintf("cmd#%d", i), f.line)
		s.ep.Direction = finding.Inbound
		s.ep.Name = f.server
		s.ep.Attrs["server"] = f.server
		if f.pinned {
			s.ep.Line = f.flagLine
			s.ep.TLS13 = false
			s.ep.MinTLS = f.version
			s.ep.Sources = append(s.ep.Sources, finding.Source{Role: "flag", File: rel, Line: f.flagLine, Text: "--ssl-version " + f.value})
		}
		sites = append(sites, s)
	}
	return sites
}
