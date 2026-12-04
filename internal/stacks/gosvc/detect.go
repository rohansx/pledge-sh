package gosvc

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/image"
	"github.com/pledge-dev/pledge/internal/probe"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

// Stack is the Go service implementation.
type Stack struct{}

func init() { stack.Register(Stack{}) }

// Name implements stack.Stack.
func (Stack) Name() string { return "go" }

// site is an endpoint with handles into the parsed sources.
type site struct {
	ep   finding.Endpoint
	kind string // config | listeners | godebug
	gf   *goFile
	cfg  *config
	mod  *goMod
	df   *image.Dockerfile
	// stage is the golang stage of df that compiles the service.
	stage    image.Stage
	hasStage bool
	gd       godebugSetting   // kind godebug
	settings []godebugSetting // GODEBUG settings that apply to this endpoint
}

type tree struct {
	r     *repo.Repo
	files []*goFile
	mods  []*goMod
	dfs   []*image.Dockerfile // Dockerfiles with a golang stage
	gds   []godebugSetting
	sites []*site
}

func under(dir, file string) bool {
	return dir == "." || dir == "" || strings.HasPrefix(file, dir+"/")
}

func (t *tree) modOf(file string) *goMod {
	var best *goMod
	for _, m := range t.mods {
		if under(m.dir, file) && (best == nil || len(m.dir) > len(best.dir)) {
			best = m
		}
	}
	return best
}

func golangStage(df *image.Dockerfile) (image.Stage, bool) {
	for _, st := range df.Stages {
		if f, ok := image.Lookup(st.Image); ok && f.Stack == "go" {
			return st, true
		}
	}
	for _, st := range df.Stages {
		if strings.Contains(st.Image, "golang") {
			return st, true
		}
	}
	return image.Stage{}, false
}

func skipGo(rel string) bool {
	if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
		return true
	}
	for _, part := range strings.Split(path.Dir(rel), "/") {
		if part == "testdata" || strings.HasPrefix(part, "_") {
			return true
		}
	}
	return false
}

func groupName(id uint16) string { return probe.Group(id).String() }

func scan(r *repo.Repo) *tree {
	t := &tree{r: r}
	for _, rel := range r.Files() {
		base := path.Base(rel)
		switch {
		case base == "go.mod":
			if data, err := r.Read(rel); err == nil {
				m := parseGoMod(rel, data)
				t.mods = append(t.mods, m)
				t.gds = append(t.gds, m.godebug...)
			}
		case image.IsDockerfile(rel):
			if data, err := r.Read(rel); err == nil {
				t.gds = append(t.gds, dockerGodebug(rel, data)...)
			}
		case strings.HasSuffix(rel, ".yml") || strings.HasSuffix(rel, ".yaml"):
			if data, err := r.Read(rel); err == nil {
				t.gds = append(t.gds, yamlGodebug(rel, data)...)
			}
		case !skipGo(rel):
			data, err := r.Read(rel)
			if err != nil || !(strings.Contains(string(data), "tls") || strings.Contains(string(data), "go:debug")) {
				continue
			}
			if gf, ok := parseGo(rel, data); ok {
				t.files = append(t.files, gf)
				t.gds = append(t.gds, gf.godebug...)
			}
		}
	}
	for _, df := range image.All(r) {
		if _, ok := golangStage(df); ok {
			t.dfs = append(t.dfs, df)
		}
	}

	for _, gf := range t.files {
		inboundConfig := false
		for _, c := range gf.configs {
			dir, why := c.direction(gf.listens)
			maxCaps := c.maxV != nil && c.maxV.literal && c.maxV.version < 0x0304
			if dir == finding.Outbound && c.curves == nil && !maxCaps {
				continue // a client on library defaults offers the hybrid
			}
			if len(c.inbound) == 0 && c.curves == nil && c.minV == nil && c.maxV == nil {
				continue // nothing set and no evidence that it serves
			}
			if dir == finding.Inbound {
				inboundConfig = true
			}
			s := &site{kind: "config", gf: gf, cfg: c}
			s.ep = finding.Endpoint{ID: finding.MakeID("go", gf.rel, c.discr), Layer: "tls", Stack: "go", TLSLibrary: "Go",
				Direction: dir, File: gf.rel, Line: c.line, Name: c.fn, TLS13: true, GroupsRaw: "library default",
				Attrs: map[string]string{"direction_basis": why, "package": gf.pkg}}
			if c.curves != nil {
				f := c.curves
				s.ep.Line, s.ep.GroupsSet, s.ep.GroupsRaw = f.line, true, f.raw
				for _, id := range f.ids {
					s.ep.Groups = append(s.ep.Groups, groupName(id))
				}
				if !f.literal {
					s.ep.Attrs["groups_expr"] = f.raw
				}
				s.ep.Sources = append(s.ep.Sources, finding.Source{Role: "groups", File: gf.rel, Line: f.line, Text: "CurvePreferences: " + oneLine(f.raw)})
			}
			for _, f := range []*field{c.minV, c.maxV} {
				if f == nil {
					continue
				}
				name := "MinVersion"
				if f == c.maxV {
					name = "MaxVersion"
				}
				s.ep.Sources = append(s.ep.Sources, finding.Source{Role: "tls_versions", File: gf.rel, Line: f.line, Text: name + ": " + f.raw})
				if !f.literal {
					continue
				}
				if f == c.minV {
					s.ep.MinTLS = versionName(f.version)
					if f.version > 0x0304 {
						s.ep.TLS13 = false
					}
				} else if f.version != 0 && f.version < 0x0304 {
					s.ep.TLS13 = false
					s.ep.Attrs["max_tls"] = versionName(f.version)
				}
			}
			t.sites = append(t.sites, s)
		}
		if gf.listens && !inboundConfig {
			s := &site{kind: "listeners", gf: gf}
			s.ep = finding.Endpoint{ID: finding.MakeID("go", gf.rel, "listeners"), Layer: "tls", Stack: "go", TLSLibrary: "Go",
				Direction: finding.Inbound, File: gf.rel, Line: gf.listenLn, TLS13: true, GroupsRaw: "library default",
				Attrs: map[string]string{"direction_basis": "the file starts a TLS listener without a tls.Config of its own", "package": gf.pkg}}
			t.sites = append(t.sites, s)
		}
	}

	// One endpoint per place that switches the hybrid off.
	seen := map[string]bool{}
	for _, g := range t.gds {
		if !g.disablesHybrid() || seen[g.file+"\x00"+g.key] {
			continue
		}
		seen[g.file+"\x00"+g.key] = true
		s := &site{kind: "godebug", gd: g}
		dir, why := finding.Outbound, "no Go file under "+t.scope(g.file, g.where)+" starts a TLS listener, so this affects outbound connections"
		if t.serverUnder(t.scope(g.file, g.where)) != nil {
			dir, why = finding.Inbound, "a Go file under "+t.scope(g.file, g.where)+" starts a TLS listener"
		}
		s.ep = finding.Endpoint{ID: finding.MakeID("go", g.file, "godebug:"+g.key), Layer: "tls", Stack: "go", TLSLibrary: "Go",
			Direction: dir, File: g.file, Line: g.line, TLS13: true, GroupsRaw: "library default",
			PQDisabled: "GODEBUG " + g.String(),
			Attrs:      map[string]string{"direction_basis": why, "godebug": g.full, "godebug_where": g.where}}
		t.sites = append(t.sites, s)
	}

	for _, s := range t.sites {
		t.fill(s)
	}
	sort.SliceStable(t.sites, func(i, j int) bool {
		if t.sites[i].ep.File != t.sites[j].ep.File {
			return t.sites[i].ep.File < t.sites[j].ep.File
		}
		return t.sites[i].ep.Line < t.sites[j].ep.Line
	})
	return t
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// scope is the directory a GODEBUG setting governs: its own directory, or
// for deployment manifests the Go module they sit in.
func (t *tree) scope(file, where string) string {
	if where == "yaml" {
		if m := t.modOf(file); m != nil {
			return m.dir
		}
	}
	return path.Dir(file)
}

// serverUnder returns an inbound site below a directory, preferring one with
// a tls.Config.
func (t *tree) serverUnder(dir string) *site {
	var fallback *site
	for _, s := range t.sites {
		if s.kind == "godebug" || s.ep.Direction != finding.Inbound || !under(dir, s.ep.File) {
			continue
		}
		if s.kind == "config" {
			return s
		}
		if fallback == nil {
			fallback = s
		}
	}
	return fallback
}

// fill adds the facts that come from go.mod, the Dockerfile and GODEBUG.
func (t *tree) fill(s *site) {
	ep := &s.ep
	anchor := ep.File
	if s.kind == "godebug" {
		// Facts come from the service the setting applies to, if there is one.
		if srv := t.serverUnder(t.scope(s.gd.file, s.gd.where)); srv != nil {
			anchor = srv.ep.File
		}
	}
	s.mod = t.modOf(anchor)
	if df := image.Nearest(t.dfs, anchor); df != nil {
		s.df = df
		s.stage, s.hasStage = golangStage(df)
	}
	if s.kind == "godebug" && s.gd.where == "dockerfile" {
		for _, df := range t.dfs {
			if df.Path == s.gd.file {
				s.df = df
				s.stage, s.hasStage = golangStage(df)
			}
		}
	}
	// The Go version: the image that compiles the service says which
	// toolchain is used; a toolchain line pins one. The go line is only a
	// minimum, so it is recorded but never reported as the library version.
	if s.hasStage {
		if f, ok := image.Lookup(s.stage.Image); ok && f.LibraryVersion != "" {
			ep.LibraryVersion, ep.StackVersion = f.LibraryVersion, f.LibraryVersion
			ep.Attrs["go_version_source"] = "Dockerfile"
		}
		ep.Sources = append(ep.Sources, finding.Source{Role: "base_image", File: s.df.Path, Line: s.stage.Line, Text: "FROM " + s.stage.Image})
		ep.Attrs["base_image"], ep.Attrs["dockerfile"] = s.stage.Image, s.df.Path
	}
	if s.mod != nil {
		if s.mod.goVer != "" {
			ep.Attrs["go_directive"] = s.mod.goVer
			if ok, known := finding.LibrarySupportsHybrid("Go", s.mod.goVer); known && !ok {
				ep.Attrs["go_directive_implies"] = "tlsmlkem=0"
			}
		}
		if s.mod.toolchain != "" && ep.LibraryVersion == "" {
			ep.LibraryVersion, ep.StackVersion = s.mod.toolchain, s.mod.toolchain
			ep.Attrs["go_version_source"] = "go.mod toolchain"
			ep.Sources = append(ep.Sources, finding.Source{Role: "library", File: s.mod.rel, Line: s.mod.tcLine, Text: "toolchain go" + s.mod.toolchain})
		}
	}
	// GODEBUG settings that reach this endpoint.
	for _, g := range t.gds {
		if !g.disablesHybrid() {
			continue
		}
		applies := false
		switch g.where {
		case "go.mod":
			applies = s.mod != nil && s.mod.rel == g.file
		case "go:debug":
			applies = path.Dir(g.file) == path.Dir(anchor)
		case "dockerfile":
			applies = s.df != nil && s.df.Path == g.file
		case "yaml":
			applies = s.mod != nil && under(s.mod.dir, g.file)
		}
		if s.kind == "godebug" && g.file == s.gd.file && g.key == s.gd.key {
			applies = true
		}
		if !applies {
			continue
		}
		s.settings = append(s.settings, g)
		if s.kind != "godebug" {
			ep.Sources = append(ep.Sources, finding.Source{Role: "flag", File: g.file, Line: g.line, Text: "GODEBUG " + g.String()})
			ep.Attrs["godebug"] = strings.TrimPrefix(ep.Attrs["godebug"]+","+g.String(), ",")
			ep.Attrs[finding.AttrPQDisabledBy] = strings.TrimPrefix(fmt.Sprintf("%s, GODEBUG %s (%s:%d)", ep.Attrs[finding.AttrPQDisabledBy], g, g.file, g.line), ", ")
		}
	}
}

// Detect implements stack.Stack.
func (Stack) Detect(r *repo.Repo) ([]finding.Endpoint, error) {
	t := scan(r)
	out := make([]finding.Endpoint, len(t.sites))
	for i, s := range t.sites {
		out[i] = s.ep
	}
	return out, nil
}

func findSite(r *repo.Repo, id string) (*tree, *site, error) {
	t := scan(r)
	for _, s := range t.sites {
		if s.ep.ID == id {
			return t, s, nil
		}
	}
	return nil, nil, fmt.Errorf("go: endpoint %s no longer exists in the working copy", id)
}
