package python

import (
	"sort"
	"strings"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/repo"
)

// source is one parsed Python file.
type source struct {
	rel   string
	data  []byte
	toks  []token
	pair  map[int]int
	line  []int // line of each token
	encl  []int // index of the innermost open bracket around each token, or -1
	first map[int]int
	defs  []def
}

// def is a function definition and the lines its body spans.
type def struct {
	tok, line, endLine, indent int
	params                     []string
}

// creation is an assignment of a new SSLContext to a receiver.
type creation struct {
	tok      int // first token of the receiver
	line     int
	endTok   int    // closing parenthesis of the constructor call
	protoTok int    // the ssl.PROTOCOL_* identifier, or -1
	proto    string // e.g. PROTOCOL_TLSv1_2
	purpose  string // CLIENT_AUTH or SERVER_AUTH, for create_default_context
	factory  string // SSLContext or create_default_context
}

// groupCall is a set_ecdh_curve or set_groups call.
type groupCall struct {
	recv    []string
	recvTok int
	nameTok int
	open    int
	ordinal int
}

// facts is everything a scope says about one context object.
type facts struct {
	from, to   int // token range of the scope
	scopeName  string
	isParam    bool
	creations  []creation
	minTok     int // TLSVersion member assigned to minimum_version, or -1
	maxTok     int
	noTLS13    []int // token index of each OP_NO_TLSv1_3
	ciphers    string
	hasCiphers bool
	options    []string // other ssl.OP_* names or-ed into options
	certFile   string
	keyFile    string
	in, out    []string // evidence for each direction
}

func load(r *repo.Repo, rel string) *source {
	data, err := r.Read(rel)
	if err != nil {
		return nil
	}
	s := &source{rel: rel, data: data, toks: lex(data), first: map[int]int{}}
	s.pair = pairs(s.toks)
	s.line = make([]int, len(s.toks))
	s.encl = make([]int, len(s.toks))
	var stack []int
	ln, off := 1, 0
	for i, t := range s.toks {
		ln += strings.Count(string(data[off:t.start]), "\n")
		off = t.start
		s.line[i] = ln
		if t.kind == tPunct && (t.text == ")" || t.text == "]" || t.text == "}") && len(stack) > 0 {
			stack = stack[:len(stack)-1]
		}
		s.encl[i] = -1
		if len(stack) > 0 {
			s.encl[i] = stack[len(stack)-1]
		}
		if _, seen := s.first[ln]; !seen && s.encl[i] < 0 && !(t.kind == tPunct && (t.text == ")" || t.text == "]" || t.text == "}")) {
			s.first[ln] = i
		}
		if t.kind == tPunct && (t.text == "(" || t.text == "[" || t.text == "{") {
			stack = append(stack, i)
		}
	}
	s.findDefs()
	return s
}

func (s *source) col(tok int) int {
	start := s.toks[tok].start
	nl := strings.LastIndexByte(string(s.data[:start]), '\n')
	return len(strings.ReplaceAll(string(s.data[nl+1:start]), "\t", "        "))
}

func (s *source) findDefs() {
	var lines []int
	for ln := range s.first {
		lines = append(lines, ln)
	}
	sort.Ints(lines)
	for li, ln := range lines {
		i := s.first[ln]
		d := i
		if s.toks[d].is(tIdent, "async") && d+1 < len(s.toks) {
			d++
		}
		if !s.toks[d].is(tIdent, "def") || d+2 >= len(s.toks) || !s.toks[d+2].is(tPunct, "(") {
			continue
		}
		df := def{tok: d, line: ln, indent: s.col(i), endLine: 1 << 30}
		closeIdx := s.pair[d+2]
		for k := d + 3; k < closeIdx; k++ {
			if s.toks[k].kind == tIdent && s.encl[k] == d+2 && (s.toks[k-1].is(tPunct, "(") || s.toks[k-1].is(tPunct, ",") || s.toks[k-1].is(tPunct, "*")) {
				df.params = append(df.params, s.toks[k].text)
			}
		}
		for _, later := range lines[li+1:] {
			if s.col(s.first[later]) <= df.indent {
				df.endLine = later
				break
			}
		}
		s.defs = append(s.defs, df)
	}
}

// scope returns the innermost function around a token, or nil at module level.
func (s *source) scope(tok int) *def {
	var best *def
	ln := s.line[tok]
	for i := range s.defs {
		d := &s.defs[i]
		if d.line < ln && ln < d.endLine && (best == nil || d.line > best.line) {
			best = d
		}
	}
	return best
}

// chainBefore reads the dotted name that ends just before token dot.
func (s *source) chainBefore(dot int) (parts []string, start int) {
	i := dot - 1
	for i >= 0 && s.toks[i].kind == tIdent {
		parts = append([]string{s.toks[i].text}, parts...)
		start = i
		if i-1 >= 0 && s.toks[i-1].is(tPunct, ".") {
			i -= 2
			continue
		}
		break
	}
	return parts, start
}

// chainAt reports whether the dotted name starts at token k, and where it ends.
func (s *source) chainAt(k int, parts []string) (after int, ok bool) {
	if k > 0 && s.toks[k-1].is(tPunct, ".") {
		return 0, false
	}
	for n, p := range parts {
		i := k + 2*n
		if i >= len(s.toks) || !s.toks[i].is(tIdent, p) {
			return 0, false
		}
		if n < len(parts)-1 && (i+1 >= len(s.toks) || !s.toks[i+1].is(tPunct, ".")) {
			return 0, false
		}
	}
	return k + 2*len(parts) - 2, true
}

// stmtEnd returns the index after the last token of the logical line that
// holds token k.
func (s *source) stmtEnd(k int) int {
	i := k
	for i+1 < len(s.toks) {
		next := i + 1
		if s.encl[next] < 0 && s.line[next] != s.line[i] && !(s.toks[next].kind == tPunct && strings.Contains(")]}", s.toks[next].text)) {
			break
		}
		if s.toks[next].is(tPunct, ";") && s.encl[next] < 0 {
			break
		}
		i = next
	}
	return i + 1
}

var serverCalls = map[string]bool{"create_server": true, "start_server": true, "create_unix_server": true, "start_unix_server": true,
	"serve": true, "run_app": true, "TCPSite": true, "HTTPServer": true}

var clientCalls = map[string]bool{"open_connection": true, "create_connection": true, "create_unix_connection": true, "connect": true,
	"TCPConnector": true, "urlopen": true, "HTTPSConnection": true, "HTTPSHandler": true, "SMTP_SSL": true, "IMAP4_SSL": true}

// creationAt parses "recv = [ssl.]SSLContext(...)" starting at the token
// after the equals sign.
func (s *source) creationAt(recvTok, rhs int) (creation, bool) {
	t := s.toks
	i := rhs
	if i+1 < len(t) && t[i].kind == tIdent && t[i+1].is(tPunct, ".") {
		i += 2
	}
	if i+1 >= len(t) || t[i].kind != tIdent || !t[i+1].is(tPunct, "(") {
		return creation{}, false
	}
	name := t[i].text
	if name != "SSLContext" && name != "create_default_context" {
		return creation{}, false
	}
	c := creation{tok: recvTok, line: s.line[recvTok], endTok: s.pair[i+1], protoTok: -1, factory: name}
	for k := i + 2; k < c.endTok; k++ {
		if t[k].kind != tIdent {
			continue
		}
		if strings.HasPrefix(t[k].text, "PROTOCOL_") {
			c.protoTok, c.proto = k, t[k].text
		}
		if t[k].text == "CLIENT_AUTH" || t[k].text == "SERVER_AUTH" {
			c.purpose = t[k].text
		}
	}
	return c, true
}

// gather reads everything the scope around token at says about a receiver.
func (s *source) gather(recv []string, at int) *facts {
	t := s.toks
	f := &facts{from: 0, to: len(t), scopeName: "the module", minTok: -1, maxTok: -1}
	if d := s.scope(at); d != nil {
		f.scopeName = t[d.tok+1].text + "()"
		for f.from < len(t) && s.line[f.from] < d.line {
			f.from++
		}
		f.to = f.from
		for f.to < len(t) && s.line[f.to] < d.endLine {
			f.to++
		}
		if len(recv) == 1 {
			for _, p := range d.params {
				if p == recv[0] {
					f.isParam = true
				}
			}
		}
	}
	for k := f.from; k < f.to; k++ {
		after, ok := s.chainAt(k, recv)
		if !ok {
			continue
		}
		nxt := after + 1
		if nxt >= len(t) {
			break
		}
		// ssl=context inside a call
		if k >= 2 && t[k-1].is(tPunct, "=") && t[k-2].kind == tIdent && s.encl[k] >= 1 && (t[nxt].is(tPunct, ",") || t[nxt].is(tPunct, ")")) {
			open := s.encl[k]
			if kw := t[k-2].text; t[open].is(tPunct, "(") && t[open-1].kind == tIdent && (kw == "ssl" || kw == "ssl_context" || kw == "context" || kw == "sslcontext") {
				callee := t[open-1].text
				if serverCalls[callee] {
					f.in = append(f.in, "passed to "+callee+"()")
				} else if clientCalls[callee] {
					f.out = append(f.out, "passed to "+callee+"()")
				}
			}
		}
		if t[nxt].is(tPunct, "=") && s.encl[k] < 0 {
			if c, ok := s.creationAt(k, nxt+1); ok {
				f.creations = append(f.creations, c)
				switch {
				case c.proto == "PROTOCOL_TLS_SERVER" || c.purpose == "CLIENT_AUTH":
					f.in = append(f.in, "created for servers")
				case c.proto == "PROTOCOL_TLS_CLIENT" || c.purpose == "SERVER_AUTH" || (c.factory == "create_default_context" && c.purpose == ""):
					f.out = append(f.out, "created for clients")
				}
			}
			continue
		}
		if !t[nxt].is(tPunct, ".") || nxt+2 >= len(t) || t[nxt+1].kind != tIdent {
			continue
		}
		name, op := t[nxt+1].text, nxt+2
		end := s.stmtEnd(k)
		switch {
		case (name == "minimum_version" || name == "maximum_version") && t[op].is(tPunct, "=") && t[end-1].kind == tIdent:
			if name == "minimum_version" {
				f.minTok = end - 1
			} else {
				f.maxTok = end - 1
			}
		case name == "options" && t[op].is(tPunct, "|="):
			for j := op + 1; j < end; j++ {
				if t[j].is(tIdent, "OP_NO_TLSv1_3") {
					f.noTLS13 = append(f.noTLS13, j)
				} else if t[j].kind == tIdent && strings.HasPrefix(t[j].text, "OP_") {
					f.options = append(f.options, t[j].text)
				}
			}
		case name == "set_ciphers" && t[op].is(tPunct, "("):
			text, plain := "", true
			for j := op + 1; j < s.pair[op]; j++ {
				if t[j].kind != tString || t[j].fmt {
					plain = false
					break
				}
				text += t[j].text
			}
			if plain && text != "" {
				f.ciphers, f.hasCiphers = text, true
			}
		case name == "wrap_socket" && t[op].is(tPunct, "("):
			side := ""
			for j := op + 1; j+2 < s.pair[op]; j++ {
				if t[j].is(tIdent, "server_side") && t[j+1].is(tPunct, "=") {
					side = t[j+2].text
				}
			}
			switch side {
			case "True":
				f.in = append(f.in, "wrap_socket(server_side=True)")
			case "", "False":
				f.out = append(f.out, "wrap_socket() as a client")
			}
		case name == "load_cert_chain" && t[op].is(tPunct, "("):
			pos := 0
			for j := op + 1; j < s.pair[op]; j++ {
				if s.encl[j] != op || t[j].kind != tString || t[j].fmt {
					continue
				}
				switch {
				case t[j-1].is(tPunct, "=") && t[j-2].is(tIdent, "certfile"):
					f.certFile = t[j].text
				case t[j-1].is(tPunct, "=") && t[j-2].is(tIdent, "keyfile"):
					f.keyFile = t[j].text
				case t[j-1].is(tPunct, "(") && pos == 0:
					f.certFile, pos = t[j].text, 1
				case t[j-1].is(tPunct, ",") && pos == 1:
					f.keyFile, pos = t[j].text, 2
				}
			}
		}
	}
	return f
}

// direction settles which side the context is on, or explains why not.
func (f *facts) direction() (finding.Direction, string) {
	switch {
	case len(f.in) > 0 && len(f.out) == 0:
		return finding.Inbound, ""
	case len(f.out) > 0 && len(f.in) == 0:
		return finding.Outbound, ""
	case len(f.in) > 0:
		return "", "undetermined: " + f.scopeName + " uses the context for both directions (" + f.in[0] + "; " + f.out[0] + ")"
	case f.isParam:
		return "", "undetermined: the context is passed in to " + f.scopeName + " by its callers"
	}
	return "", "undetermined: nothing in " + f.scopeName + " shows whether the context serves or connects"
}

// groupCalls lists every set_ecdh_curve and set_groups call in the file.
func (s *source) groupCalls() []groupCall {
	var out []groupCall
	t := s.toks
	for i := 1; i+1 < len(t); i++ {
		if !(t[i].is(tIdent, "set_ecdh_curve") || t[i].is(tIdent, "set_groups")) || !t[i-1].is(tPunct, ".") || !t[i+1].is(tPunct, "(") {
			continue
		}
		recv, start := s.chainBefore(i - 1)
		if len(recv) == 0 {
			continue
		}
		out = append(out, groupCall{recv: recv, recvTok: start, nameTok: i, open: i + 1, ordinal: len(out)})
	}
	return out
}

// allCreations lists every "x = SSLContext(...)" statement in the file.
func (s *source) allCreations() (out []creation, recvs [][]string) {
	t := s.toks
	for i := 1; i < len(t); i++ {
		if !t[i].is(tPunct, "=") || s.encl[i] >= 0 || t[i-1].kind != tIdent {
			continue
		}
		recv, start := s.chainBefore(i)
		if len(recv) == 0 || s.first[s.line[start]] != start {
			continue
		}
		if c, ok := s.creationAt(start, i+1); ok {
			out = append(out, c)
			recvs = append(recvs, recv)
		}
	}
	return out, recvs
}
