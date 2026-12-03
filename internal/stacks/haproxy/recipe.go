package haproxy

import (
	"fmt"
	"sort"
	"strings"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/image"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

// RecipeVersion changes whenever the edit logic changes.
const RecipeVersion = "haproxy-kx@1.0.0"

// Recipe implements stack.Fixer.
func (Stack) Recipe() string { return RecipeVersion }

// change collects the edits to each file, all against the tree as scanned.
type change struct {
	edits map[string]*edits
	steps []string
}

func (c *change) in(f *file) *edits {
	if c.edits[f.rel] == nil {
		c.edits[f.rel] = &edits{}
	}
	return c.edits[f.rel]
}

func (c *change) step(format string, args ...any) {
	c.steps = append(c.steps, fmt.Sprintf(format, args...))
}

// Fix implements stack.Fixer.
//
// Preconditions: the linked OpenSSL is 3.5 or newer (read live from the
// baseline container when available). Prerequisite: otherwise move the base
// image to a release that ships OpenSSL 3.5. The edit: set the group list
// (ssl-default-bind-curves in the global section, or curves on the bind line)
// to the profile's groups with one preference tier per hybrid, and make sure
// TLS 1.3 can be negotiated on every bind the list governs. Observability:
// HAProxy has no named log formats, so the recipe says how to log the
// negotiated group rather than rewrite the site's log-format.
func (Stack) Fix(r *repo.Repo, ep finding.Endpoint, kx policy.KX, fc stack.FixContext) (*stack.Change, error) {
	t, s, err := findSite(r, ep.ID)
	if err != nil {
		return nil, err
	}
	if s.ep.Templated {
		return nil, &stack.Unresolved{File: s.ep.File, Line: s.ep.Line, Expr: s.ep.GroupsRaw,
			Reason: "the group list comes from a template variable"}
	}
	ch := &stack.Change{}
	c := &change{edits: map[string]*edits{}}
	groups := stack.OpenSSLGroups(kx)
	files := map[string]bool{}

	// Prerequisite: a library with ML-KEM.
	libVersion, libSource := s.ep.LibraryVersion, "the base image"
	if fc.Live.LibraryVersion != "" {
		libVersion, libSource = fc.Live.LibraryVersion, "the running container"
	}
	if supports, known := finding.LibrarySupportsHybrid("OpenSSL", libVersion); known && !supports {
		if s.df == nil {
			return nil, &stack.Blocked{Reason: fmt.Sprintf("HAProxy is linked against OpenSSL %s (read from %s), which has no ML-KEM, and this repository has no Dockerfile that controls the image.", libVersion, libSource)}
		}
		st, _ := s.df.Final()
		next, ok := image.Upgrade(st.Image)
		if !ok {
			return nil, &stack.Blocked{Reason: fmt.Sprintf("HAProxy is linked against OpenSSL %s, which has no ML-KEM, and no mechanical upgrade is known for base image %s.", libVersion, st.Image),
				Tried: []string{"looked for a newer tag of " + st.Image + " that ships OpenSSL 3.5"}}
		}
		if err := r.Write(s.df.Path, s.df.SetImage(st, next)); err != nil {
			return nil, err
		}
		files[s.df.Path] = true
		c.step("Moved the base image in `%s` from `%s` to `%s`, because OpenSSL %s has no ML-KEM.", s.df.Path, st.Image, next, libVersion)
		ch.Notes = append(ch.Notes, fmt.Sprintf("The base image changes from %s to %s. Review any packages your image installs on top of it.", st.Image, next))
	}

	// The edit: the group list.
	switch s.kind {
	case kindDefault:
		if s.line.Tokens[s.value] != groups || string(s.f.cfg.Data[s.line.Spans[s.value][0]:s.line.Spans[s.value][1]]) != groups {
			c.in(s.f).replace(s.line.Spans[s.value], groups)
			c.step("Set `ssl-default-bind-curves %s` in the global section of `%s` (was `%s`).", groups, s.f.rel, s.ep.GroupsRaw)
		}
	case kindBind:
		if s.line.Tokens[s.value] != groups || string(s.f.cfg.Data[s.line.Spans[s.value][0]:s.line.Spans[s.value][1]]) != groups {
			c.in(s.f).replace(s.line.Spans[s.value], groups)
			c.step("Set `curves %s` on the `bind %s` line of `%s` (was `%s`).", groups, s.line.Tokens[1], s.f.rel, s.ep.GroupsRaw)
		}
	case kindUnset:
		line := "ssl-default-bind-curves " + groups
		if g := s.f.cfg.Section("global"); g != nil {
			// One line in the global section covers every TLS bind in the file.
			anchor, indent := g.Head, "    "
			if len(g.Lines) > 0 {
				anchor = g.Lines[len(g.Lines)-1]
				for _, l := range g.Lines {
					if strings.HasPrefix(l.Tokens[0], "ssl-default-bind-") {
						anchor = l
					}
				}
				indent = indentOf(s.f.cfg.Data, anchor.Start)
			}
			c.in(s.f).insertAfter(anchor, indent, line)
			c.step("Added `%s` to the global section of `%s`.", line, s.f.rel)
		} else {
			// No global section is in reach: the file gets one. HAProxy merges
			// repeated global sections, so this is valid wherever the file is loaded.
			c.in(s.f).replace([2]int{0, 0}, "global\n    "+line+"\n\n")
			c.step("Added a global section with `%s` to `%s`.", line, s.f.rel)
		}
	}

	// TLS versions: the hybrid exists only in TLS 1.3.
	need13 := kx.TLS12 == "disable"
	for _, o := range s.opts {
		s.fixVersions(c, s.gf, o, 1, need13)
	}
	for _, b := range s.binds {
		s.fixVersions(c, b.f, b.l, 2, need13)
	}
	if need13 {
		s.raiseMinimum(c)
	}

	if kx.LogGroup {
		ch.Notes = append(ch.Notes, "HAProxy has no named log formats, so no logging was changed. To measure which clients still connect classically, add `%[ssl_fc_curve]` to the `log-format` of your TLS frontends.")
	}
	if len(t.outbound(s.f)) > 0 {
		ch.Notes = append(ch.Notes, fmt.Sprintf("`%s` also sets curves for connections to backend servers (`ssl-default-server-curves` or `curves` on a server line). Those are outbound and were not changed.", s.f.rel))
	}

	// Apply: every edit was computed against the tree as scanned.
	var rels []string
	for rel := range c.edits {
		rels = append(rels, rel)
	}
	sort.Strings(rels)
	for _, rel := range rels {
		f := t.files[rel]
		out := c.edits[rel].apply(f.cfg.Data)
		if string(out) == string(f.cfg.Data) {
			continue
		}
		if err := r.Write(rel, out); err != nil {
			return nil, err
		}
		files[rel] = true
	}
	if len(files) == 0 {
		return nil, &stack.NoChange{Reason: "the working copy already matches the recipe's output"}
	}
	for f := range files {
		ch.Files = append(ch.Files, f)
	}
	sort.Strings(ch.Files)
	ch.Steps = c.steps
	ch.Summary = fmt.Sprintf("Sets HAProxy key exchange to %s under the %s profile.", groups, kx.Profile)
	ch.Affected = stack.AffectedClients(fc.Baseline, kx)
	return ch, nil
}

// fixVersions edits the version options among the words of l (from index
// from) so that TLS 1.3 can be negotiated, and TLS 1.2 cannot when only13.
func (s *site) fixVersions(c *change, f *file, l *Line, from int, only13 bool) {
	if f == nil {
		return
	}
	e := c.in(f)
	what := "`" + l.Tokens[0] + "`"
	if l.Is("bind") {
		what = "the `bind " + l.Tokens[1] + "` line"
	}
	floor := "TLSv1.2"
	if only13 {
		floor = "TLSv1.3"
	}
	for i := from; i < len(l.Tokens); i++ {
		tok := l.Tokens[i]
		switch {
		case tok == "ssl-max-ver" && i+1 < len(l.Tokens):
			if v, ok := tlsVersions[l.Tokens[i+1]]; ok && v < 13 {
				e.replace(l.Spans[i+1], "TLSv1.3")
				c.step("Raised `ssl-max-ver` from %s to TLSv1.3 on %s in `%s`.", l.Tokens[i+1], what, f.rel)
			}
			i++
		case tok == "ssl-min-ver" && i+1 < len(l.Tokens):
			if v, ok := tlsVersions[l.Tokens[i+1]]; ok && only13 && v < 13 {
				e.replace(l.Spans[i+1], "TLSv1.3")
				c.step("Raised `ssl-min-ver` from %s to TLSv1.3 on %s in `%s`.", l.Tokens[i+1], what, f.rel)
			}
			i++
		case tok == "no-tlsv13":
			if len(l.Tokens) == from+1 && !l.Is("bind") {
				e.removeLine(f.cfg.Data, l)
			} else {
				e.removeToken(l, i)
			}
			c.step("Removed `no-tlsv13` from %s in `%s`.", what, f.rel)
		case tok == "force-sslv3" || strings.HasPrefix(tok, "force-tlsv1"):
			v, ok := tlsVersions["TLSv1."+strings.TrimPrefix(tok, "force-tlsv1")]
			if tok == "force-sslv3" {
				v, ok = 3, true
			}
			if ok && v < 13 {
				keep := floor
				if v < 12 && !only13 {
					// Do not narrow what the site accepted: keep its old floor.
					keep = versionName(v)
				}
				e.replace(l.Spans[i], "ssl-min-ver "+keep)
				c.step("Replaced `%s` with `ssl-min-ver %s` on %s in `%s`, so TLS 1.3 can be negotiated.", tok, keep, what, f.rel)
			}
		}
	}
}

// raiseMinimum makes TLS 1.3 the minimum where no option on the governing
// lines sets a minimum yet (existing ones were raised by fixVersions).
func (s *site) raiseMinimum(c *change) {
	hasMin := func(l *Line, from int) bool {
		return l.Arg("ssl-min-ver", from) >= 0 || l.Has("force-tlsv13", from) || l.Has("force-tlsv12", from) ||
			l.Has("force-tlsv11", from) || l.Has("force-tlsv10", from) || l.Has("force-sslv3", from)
	}
	if s.kind == kindBind || s.gf == nil || s.gf.cfg.Section("global") == nil {
		for _, b := range s.binds {
			if !hasMin(b.l, 2) {
				c.in(b.f).appendWords(b.l, "ssl-min-ver TLSv1.3")
				c.step("Added `ssl-min-ver TLSv1.3` to the `bind %s` line in `%s`.", b.l.Tokens[1], b.f.rel)
			}
		}
		return
	}
	for _, o := range s.opts {
		if hasMin(o, 1) {
			return
		}
	}
	if len(s.opts) > 0 {
		o := s.opts[len(s.opts)-1]
		c.in(s.gf).appendWords(o, "ssl-min-ver TLSv1.3")
		c.step("Added `ssl-min-ver TLSv1.3` to `ssl-default-bind-options` in `%s`.", s.gf.rel)
		return
	}
	line := "ssl-default-bind-options ssl-min-ver TLSv1.3"
	g := s.gf.cfg.Section("global")
	anchor, indent := g.Head, "    "
	if len(g.Lines) > 0 {
		anchor = g.Lines[len(g.Lines)-1]
		for _, l := range g.Lines {
			if strings.HasPrefix(l.Tokens[0], "ssl-default-bind-") {
				anchor = l
			}
		}
		indent = indentOf(s.gf.cfg.Data, anchor.Start)
	}
	c.in(s.gf).insertAfter(anchor, indent, line)
	c.step("Added `%s` to the global section of `%s`.", line, s.gf.rel)
}

// outbound returns the lines of f that set curves for connections HAProxy
// makes to its backends.
func (t *tree) outbound(f *file) []*Line {
	out := f.cfg.Find("global", "ssl-default-server-curves")
	for _, l := range f.cfg.Lines {
		if (l.Is("server") || l.Is("default-server") || l.Is("server-template")) && l.Arg("curves", 1) >= 0 {
			out = append(out, l)
		}
	}
	return out
}

// RenderGroups implements stack.GroupSyntax.
func (Stack) RenderGroups(kx policy.KX) string { return stack.OpenSSLGroups(kx) }

// ParseGroups implements stack.GroupSyntax.
func (Stack) ParseGroups(raw string) ([]string, [][]string) { return stack.ParseOpenSSLGroups(raw) }
