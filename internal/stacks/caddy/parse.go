// Package caddy finds key exchange settings in Caddyfiles and Caddy JSON
// configuration, rewrites them, and describes how to run the result.
//
// Verified with the handshake harness on the official image caddy:2
// (Caddy v2.11.9, built with go1.27.3):
//
//   - With no "curves" option Caddy accepts X25519MLKEM768, X25519 and P-256
//     and refuses P-384-only clients. It negotiates the hybrid, and asks a
//     client that sent only a classical share to retry with it.
//   - "curves x25519 secp256r1" negotiates X25519 with a modern client.
//   - "curves x25519mlkem768 secp384r1" passes the aligned profile. The order
//     of the list is ignored ("curves secp384r1 x25519mlkem768" behaves the
//     same): Caddy passes it to crypto/tls, which only filters by it.
//   - "protocols tls1.2 tls1.2" switches TLS 1.3 off.
package caddy

import (
	"fmt"
	"strings"
)

type tok struct {
	text       string
	start, end int
	line       int
}

// node is one directive: its name and arguments, and its block if any.
type node struct {
	toks     []tok
	block    []*node
	hasBlock bool
	open     int // offset of "{"
	close    int // offset of "}"
	parent   *node
}

func (n *node) name() string {
	if len(n.toks) == 0 {
		return ""
	}
	return n.toks[0].text
}

func (n *node) args() []string {
	var out []string
	for _, t := range n.toks[min(1, len(n.toks)):] {
		out = append(out, t.text)
	}
	return out
}

func (n *node) child(name string) *node {
	for _, c := range n.block {
		if c.name() == name {
			return c
		}
	}
	return nil
}

// Caddyfile is a parsed Caddyfile.
type Caddyfile struct {
	Data  []byte
	nodes []*node
}

func (c *Caddyfile) walk(fn func(*node)) {
	var rec func(ns []*node)
	rec = func(ns []*node) {
		for _, n := range ns {
			fn(n)
			rec(n.block)
		}
	}
	rec(c.nodes)
}

// tokenize splits a Caddyfile into lines of tokens.
func tokenize(data []byte) ([][]tok, error) {
	var lines [][]tok
	var cur []tok
	line := 1
	flush := func() {
		if len(cur) > 0 {
			lines = append(lines, cur)
			cur = nil
		}
	}
	for i := 0; i < len(data); {
		c := data[i]
		switch {
		case c == '\n':
			flush()
			line++
			i++
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case c == '\\' && i+1 < len(data) && data[i+1] == '\n':
			line++
			i += 2
		case c == '#':
			for i < len(data) && data[i] != '\n' {
				i++
			}
		case c == '"' || c == '`':
			start, startLine := i, line
			i++
			var sb strings.Builder
			for i < len(data) && data[i] != c {
				if c == '"' && data[i] == '\\' && i+1 < len(data) {
					i++
				}
				if data[i] == '\n' {
					line++
				}
				sb.WriteByte(data[i])
				i++
			}
			if i >= len(data) {
				return nil, fmt.Errorf("caddyfile: unterminated quote on line %d", startLine)
			}
			i++
			cur = append(cur, tok{text: sb.String(), start: start, end: i, line: startLine})
		default:
			start := i
			for i < len(data) && data[i] != ' ' && data[i] != '\t' && data[i] != '\n' && data[i] != '\r' {
				i++
			}
			cur = append(cur, tok{text: string(data[start:i]), start: start, end: i, line: line})
		}
	}
	flush()
	return lines, nil
}

// ParseCaddyfile parses the block structure of a Caddyfile.
func ParseCaddyfile(data []byte) (*Caddyfile, error) {
	lines, err := tokenize(data)
	if err != nil {
		return nil, err
	}
	cf := &Caddyfile{Data: data}
	var stack []*node
	add := func(n *node) {
		if len(stack) == 0 {
			cf.nodes = append(cf.nodes, n)
			return
		}
		p := stack[len(stack)-1]
		n.parent = p
		p.block = append(p.block, n)
	}
	for _, l := range lines {
		// "}" closes the current block; "} else {" style does not exist in Caddyfiles.
		for len(l) > 0 && l[0].text == "}" && l[0].end-l[0].start == 1 {
			if len(stack) == 0 {
				return nil, fmt.Errorf("caddyfile: unexpected } on line %d", l[0].line)
			}
			stack[len(stack)-1].close = l[0].start
			stack = stack[:len(stack)-1]
			l = l[1:]
		}
		if len(l) == 0 {
			continue
		}
		n := &node{toks: l}
		if last := l[len(l)-1]; last.text == "{" && last.end-last.start == 1 {
			n.toks, n.hasBlock, n.open = l[:len(l)-1], true, last.start
			add(n)
			stack = append(stack, n)
			continue
		}
		add(n)
	}
	if len(stack) > 0 {
		return nil, fmt.Errorf("caddyfile: unclosed block opened on line %d", stack[len(stack)-1].line())
	}
	return cf, nil
}

func (n *node) line() int {
	if len(n.toks) > 0 {
		return n.toks[0].line
	}
	return 0
}

// isSite reports whether a top-level node is a site block (not the global
// options block and not a snippet).
func (n *node) isSite() bool {
	if n.parent != nil || !n.hasBlock || len(n.toks) == 0 {
		return false
	}
	name := n.name()
	return !(strings.HasPrefix(name, "(") && strings.HasSuffix(name, ")"))
}

// servesTLS reports whether any address of a site is served over HTTPS.
func (n *node) servesTLS() bool {
	for _, t := range n.toks {
		a := strings.TrimSuffix(t.text, ",")
		if a == "" || strings.HasPrefix(a, "http://") || strings.HasSuffix(a, ":80") {
			continue
		}
		return true
	}
	return false
}

func templated(args []string) bool {
	for _, a := range args {
		if strings.Contains(a, "{$") || strings.Contains(a, "{env.") || strings.Contains(a, "{{") {
			return true
		}
	}
	return false
}
