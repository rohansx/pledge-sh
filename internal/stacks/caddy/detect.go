package caddy

import (
	"bytes"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/image"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

// Stack is the Caddy implementation.
type Stack struct{}

func init() { stack.Register(Stack{}) }

// Name implements stack.Stack.
func (Stack) Name() string { return "caddy" }

var caddyfileName = regexp.MustCompile(`(?i)(^|/)caddyfile(\.[^/]*)?$|\.caddyfile$|\.caddy$`)

// site is an endpoint with handles into the parsed file.
type site struct {
	ep    finding.Endpoint
	kind  string // curves | sites | json
	rel   string
	cf    *Caddyfile
	tls   *node   // kind curves: the tls block
	unset []*node // kind sites: TLS sites with no curves
	pol   jsonPolicy
	df    *image.Dockerfile
}

func tlsNodes(cf *Caddyfile) []*node {
	var out []*node
	cf.walk(func(n *node) {
		if n.name() == "tls" && n.parent != nil {
			out = append(out, n)
		}
	})
	return out
}

func topOf(n *node) *node {
	for n.parent != nil {
		n = n.parent
	}
	return n
}

var protoName = map[string]string{"tls1.2": "TLSv1.2", "tls1.3": "TLSv1.3"}

// hasCurves reports whether a site sets curves itself or through a snippet
// defined in the same file.
func hasCurves(cf *Caddyfile, s *node) bool {
	found := false
	var check func(ns []*node, depth int)
	check = func(ns []*node, depth int) {
		for _, c := range ns {
			if c.name() == "tls" && c.child("curves") != nil {
				found = true
			}
			if c.name() == "import" && len(c.toks) > 1 && depth < 4 {
				for _, top := range cf.nodes {
					if top.name() == "("+c.toks[1].text+")" {
						check(top.block, depth+1)
					}
				}
			}
		}
	}
	check(s.block, 0)
	return found
}

func scan(r *repo.Repo) []*site {
	var sites []*site
	var dfs []*image.Dockerfile
	for _, df := range image.All(r) {
		if st, ok := df.Final(); ok {
			if f, ok := image.Lookup(st.Image); ok && f.Stack == "caddy" {
				dfs = append(dfs, df)
			}
		}
	}
	for _, rel := range r.Files() {
		switch {
		case caddyfileName.MatchString(rel):
			data, err := r.Read(rel)
			if err != nil {
				continue
			}
			cf, err := ParseCaddyfile(data)
			if err != nil {
				continue
			}
			for i, n := range tlsNodes(cf) {
				cv := n.child("curves")
				if cv == nil || len(cv.toks) < 2 {
					continue
				}
				args := cv.args()
				s := &site{kind: "curves", rel: rel, cf: cf, tls: n}
				s.ep = finding.Endpoint{ID: finding.MakeID("caddy", rel, fmt.Sprintf("tls#%d", i)), Layer: "tls", Stack: "caddy",
					TLSLibrary: "Go", Direction: finding.Inbound, File: rel, Line: cv.line(), Name: strings.TrimSuffix(topOf(n).name(), ","),
					GroupsSet: true, GroupsRaw: strings.Join(args, " "), TLS13: true}
				if templated(args) {
					s.ep.Templated = true
				} else {
					for _, a := range args {
						s.ep.Groups = append(s.ep.Groups, stack.CanonicalGroup(a))
					}
				}
				s.ep.Sources = append(s.ep.Sources, finding.Source{Role: "groups", File: rel, Line: cv.line(), Text: "curves " + s.ep.GroupsRaw})
				if p := n.child("protocols"); p != nil && len(p.toks) > 1 && !templated(p.args()) {
					a := p.args()
					s.ep.MinTLS = protoName[a[0]]
					if len(a) > 1 && a[1] != "tls1.3" {
						s.ep.TLS13 = false
					}
					s.ep.Sources = append(s.ep.Sources, finding.Source{Role: "tls_versions", File: rel, Line: p.line(), Text: "protocols " + strings.Join(a, " ")})
				}
				sites = append(sites, s)
			}
			var unset []*node
			for _, n := range cf.nodes {
				if n.isSite() && n.servesTLS() && !hasCurves(cf, n) {
					unset = append(unset, n)
				}
			}
			if len(unset) > 0 {
				s := &site{kind: "sites", rel: rel, cf: cf, unset: unset}
				s.ep = finding.Endpoint{ID: finding.MakeID("caddy", rel, "sites"), Layer: "tls", Stack: "caddy", TLSLibrary: "Go",
					Direction: finding.Inbound, File: rel, Line: unset[0].line(), Name: strings.TrimSuffix(unset[0].name(), ","),
					GroupsRaw: "caddy default", TLS13: true, Attrs: map[string]string{"sites": fmt.Sprint(len(unset))}}
				sites = append(sites, s)
			}
		case strings.HasSuffix(rel, ".json"):
			data, err := r.Read(rel)
			if err != nil || !bytes.Contains(data, []byte(`"tls_connection_policies"`)) {
				continue
			}
			pols, err := scanJSON(data)
			if err != nil {
				continue
			}
			for _, p := range pols {
				if !p.hasCurves {
					continue
				}
				s := &site{kind: "json", rel: rel, pol: p}
				s.ep = finding.Endpoint{ID: finding.MakeID("caddy", rel, fmt.Sprintf("json:%s#%d", p.server, p.index)), Layer: "tls", Stack: "caddy",
					TLSLibrary: "Go", Direction: finding.Inbound, File: rel, Line: repo.LineOf(data, p.cStart), Name: p.server,
					GroupsSet: true, GroupsRaw: strings.Join(p.curves, " "), TLS13: true}
				for _, c := range p.curves {
					s.ep.Groups = append(s.ep.Groups, stack.CanonicalGroup(c))
				}
				s.ep.Sources = append(s.ep.Sources, finding.Source{Role: "groups", File: rel, Line: s.ep.Line, Text: `"curves": ` + string(data[p.cStart:p.cEnd])})
				s.ep.MinTLS = protoName[p.protoMin.value]
				if p.protoMax.set && p.protoMax.value != "tls1.3" {
					s.ep.TLS13 = false
				}
				sites = append(sites, s)
			}
		}
	}
	for _, s := range sites {
		if df := image.Nearest(dfs, s.rel); df != nil {
			s.df = df
			st, _ := df.Final()
			if s.ep.Attrs == nil {
				s.ep.Attrs = map[string]string{}
			}
			s.ep.Attrs["base_image"], s.ep.Attrs["dockerfile"] = st.Image, df.Path
			s.ep.Sources = append(s.ep.Sources, finding.Source{Role: "base_image", File: df.Path, Line: st.Line, Text: "FROM " + st.Image})
		}
	}
	sort.SliceStable(sites, func(i, j int) bool {
		if sites[i].ep.File != sites[j].ep.File {
			return sites[i].ep.File < sites[j].ep.File
		}
		return sites[i].ep.Line < sites[j].ep.Line
	})
	return sites
}

// Detect implements stack.Stack.
func (Stack) Detect(r *repo.Repo) ([]finding.Endpoint, error) {
	sites := scan(r)
	out := make([]finding.Endpoint, len(sites))
	for i, s := range sites {
		out[i] = s.ep
	}
	return out, nil
}

func findSite(r *repo.Repo, id string) (*site, error) {
	for _, s := range scan(r) {
		if s.ep.ID == id {
			return s, nil
		}
	}
	return nil, fmt.Errorf("caddy: endpoint %s no longer exists in the working copy", id)
}
