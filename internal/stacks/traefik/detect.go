package traefik

import (
	"bytes"
	"fmt"
	"sort"
	"strings"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/image"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

// Stack is the Traefik implementation.
type Stack struct{}

func init() { stack.Register(Stack{}) }

// Name implements stack.Stack.
func (Stack) Name() string { return "traefik" }

type site struct {
	ep  finding.Endpoint
	rel string
	opt *option
	df  *image.Dockerfile
}

var versionName = map[string]string{"VersionTLS10": "TLSv1.0", "VersionTLS11": "TLSv1.1", "VersionTLS12": "TLSv1.2", "VersionTLS13": "TLSv1.3"}

func scan(r *repo.Repo) []*site {
	var dfs []*image.Dockerfile
	for _, df := range image.All(r) {
		if st, ok := df.Final(); ok {
			if f, ok := image.Lookup(st.Image); ok && f.Stack == "traefik" {
				dfs = append(dfs, df)
			}
		}
	}
	var sites []*site
	for _, rel := range r.Files() {
		isTOML := strings.HasSuffix(rel, ".toml")
		if !isTOML && !strings.HasSuffix(rel, ".yml") && !strings.HasSuffix(rel, ".yaml") {
			continue
		}
		data, err := r.Read(rel)
		if err != nil || !(bytes.Contains(data, []byte("options")) || bytes.Contains(data, []byte("TLSOption"))) {
			continue
		}
		var opts []*option
		if isTOML {
			opts = parseTOML(data)
		} else {
			opts = parseYAML(data)
		}
		for _, o := range opts {
			s := &site{rel: rel, opt: o}
			s.ep = finding.Endpoint{ID: finding.MakeID("traefik", rel, o.id), Layer: "tls", Stack: "traefik", TLSLibrary: "Go",
				Direction: finding.Inbound, File: rel, Line: o.line, Name: o.name, TLS13: true, GroupsRaw: "library default",
				Attrs: map[string]string{"format": o.format}}
			if strings.HasPrefix(o.id, "tlsoption:") {
				s.ep.Attrs["kubernetes"] = strings.TrimPrefix(o.id, "tlsoption:")
			}
			if c := o.curves; c != nil {
				s.ep.Line, s.ep.GroupsSet, s.ep.GroupsRaw = c.line, true, strings.Join(c.items, " ")
				for _, it := range c.items {
					s.ep.Groups = append(s.ep.Groups, stack.CanonicalGroup(it))
				}
				s.ep.Sources = append(s.ep.Sources, finding.Source{Role: "groups", File: rel, Line: c.line, Text: "curvePreferences " + s.ep.GroupsRaw})
			}
			if v := o.minV; v != nil {
				s.ep.MinTLS = versionName[v.text]
				s.ep.Sources = append(s.ep.Sources, finding.Source{Role: "tls_versions", File: rel, Line: v.line, Text: "minVersion " + v.text})
			}
			if v := o.maxV; v != nil {
				if n, ok := versionName[v.text]; ok && n != "TLSv1.3" {
					s.ep.TLS13 = false
				}
				s.ep.Sources = append(s.ep.Sources, finding.Source{Role: "tls_versions", File: rel, Line: v.line, Text: "maxVersion " + v.text})
			}
			if df := image.Nearest(dfs, rel); df != nil {
				s.df = df
				st, _ := df.Final()
				s.ep.Attrs["base_image"], s.ep.Attrs["dockerfile"] = st.Image, df.Path
				s.ep.Sources = append(s.ep.Sources, finding.Source{Role: "base_image", File: df.Path, Line: st.Line, Text: "FROM " + st.Image})
			}
			sites = append(sites, s)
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
	return nil, fmt.Errorf("traefik: endpoint %s no longer exists in the working copy", id)
}
