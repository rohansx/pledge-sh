package apache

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
const RecipeVersion = "apache-kx@1.0.0"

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
// image to a release that ships OpenSSL 3.5. The edit: set
// SSLOpenSSLConfCmd Curves to the profile's groups with one preference tier
// per hybrid (replacing an ECDHParameters line, which takes one curve only),
// and make sure SSLProtocol allows TLS 1.3. Observability: httpd 2.4 has no
// log variable for the negotiated group, so the recipe says so instead of
// adding a log format that would record nothing.
func (Stack) Fix(r *repo.Repo, ep finding.Endpoint, kx policy.KX, fc stack.FixContext) (*stack.Change, error) {
	t, s, err := findSite(r, ep.ID)
	if err != nil {
		return nil, err
	}
	if s.ep.Templated {
		return nil, &stack.Unresolved{File: s.ep.File, Line: s.ep.Line, Expr: s.ep.GroupsRaw,
			Reason: "the group list comes from a template variable"}
	}
	if s.gated != "" {
		return nil, &stack.Blocked{Reason: s.gated, Tried: []string{"looked for another arm of the same template conditional that already lists the hybrid"}}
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
			return nil, &stack.Blocked{Reason: fmt.Sprintf("Apache httpd is linked against OpenSSL %s (read from %s), which has no ML-KEM, and this repository has no Dockerfile that controls the image.", libVersion, libSource)}
		}
		st, _ := s.df.Final()
		next, ok := image.Upgrade(st.Image)
		if !ok {
			return nil, &stack.Blocked{Reason: fmt.Sprintf("Apache httpd is linked against OpenSSL %s, which has no ML-KEM, and no mechanical upgrade is known for base image %s.", libVersion, st.Image),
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
	line := "SSLOpenSSLConfCmd Curves " + groups
	var anchor *Directive // where a new SSLProtocol line would go
	before := false
	switch {
	case s.d != nil && strings.EqualFold(s.d.Args[0], "ECDHParameters"):
		// ECDHParameters names a single curve; Curves takes the list.
		c.in(s.f).replaceArgs(s.d, 0, "Curves "+groups)
		c.step("Replaced `SSLOpenSSLConfCmd ECDHParameters %s` with `%s` in `%s`.", s.ep.GroupsRaw, line, s.f.rel)
		anchor = s.d
	case s.d != nil:
		raw := string(s.f.cfg.Data[s.d.ArgSpans[1][0]:s.d.ArgSpans[len(s.d.ArgSpans)-1][1]])
		if raw != groups {
			c.in(s.f).replaceArgs(s.d, 1, groups)
			c.step("Set `SSLOpenSSLConfCmd %s %s` in `%s` (was `%s`).", s.d.Args[0], groups, s.f.rel, s.ep.GroupsRaw)
		}
		anchor = s.d
	default:
		// No list anywhere. One line in the file's server configuration covers
		// every virtual host in it, and keeps the endpoint's identity.
		sc := s.scopes[0]
		if sc.vhost != nil {
			anchor = sc.vhost
			for anchor.Parent != nil {
				anchor = anchor.Parent
			}
			before = true
			c.in(s.f).insertBefore(s.f.cfg.Data, anchor, line)
			c.step("Added `%s` to `%s`, ahead of its virtual hosts.", line, s.f.rel)
		} else {
			for _, x := range t.flatten(s.f, s.f.cfg.Dirs, false, nil) {
				if !x.d.Section && strings.HasPrefix(strings.ToLower(x.d.Name), "ssl") {
					anchor = x.d
				}
			}
			c.in(s.f).insertAfter(s.f.cfg.Data, anchor, line)
			c.step("Added `%s` to `%s`.", line, s.f.rel)
		}
	}

	// TLS versions: the hybrid exists only in TLS 1.3.
	only13 := kx.TLS12 == "disable"
	for _, p := range s.protos {
		if p.d.Templated() {
			continue
		}
		on, ok := enabledProtocols(p.d.Args)
		if !ok {
			continue
		}
		old := strings.Join(p.d.Args, " ")
		want := ""
		switch {
		case only13:
			if on != [5]bool{false, false, false, false, true} {
				want = "-all +TLSv1.3"
			}
		case !on[4]:
			prefixed := true
			for _, a := range p.d.Args {
				if !strings.HasPrefix(a, "+") && !strings.HasPrefix(a, "-") && !strings.EqualFold(a, "all") {
					prefixed = false
				}
			}
			if prefixed {
				c.in(p.f).appendArgs(p.d, "+TLSv1.3")
				c.step("Added `+TLSv1.3` to `SSLProtocol %s` in `%s`.", old, p.f.rel)
				continue
			}
			// A bare protocol name replaces everything before it, so the list
			// is rewritten in the explicit form.
			want = "-all"
			for i, v := range on {
				if v {
					want += " +" + protocols[i]
				}
			}
			want += " +TLSv1.3"
		}
		if want != "" {
			c.in(p.f).replaceArgs(p.d, 0, want)
			c.step("Set `SSLProtocol %s` in `%s` (was `%s`).", want, p.f.rel, old)
		}
	}
	if only13 && len(s.protos) == 0 && anchor != nil {
		proto := "SSLProtocol -all +TLSv1.3"
		if before {
			c.in(s.f).insertBefore(s.f.cfg.Data, anchor, proto)
		} else {
			c.in(s.f).insertAfter(s.f.cfg.Data, anchor, proto)
		}
		c.step("Added `%s` to `%s`.", proto, s.f.rel)
	}

	if kx.LogGroup {
		ch.Notes = append(ch.Notes, "Apache httpd 2.4 has no log variable for the negotiated key exchange group, so no logging was changed. To measure which clients still connect classically, record it at a proxy in front of httpd or sample connections from the client side.")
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
		if _, err := Parse(out); err != nil {
			return nil, fmt.Errorf("apache: edit to %s produced invalid configuration: %w", rel, err)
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
	ch.Summary = fmt.Sprintf("Sets Apache httpd key exchange to %s under the %s profile.", groups, kx.Profile)
	ch.Affected = stack.AffectedClients(fc.Baseline, kx)
	return ch, nil
}

// RenderGroups implements stack.GroupSyntax.
func (Stack) RenderGroups(kx policy.KX) string { return stack.OpenSSLGroups(kx) }

// ParseGroups implements stack.GroupSyntax.
func (Stack) ParseGroups(raw string) ([]string, [][]string) { return stack.ParseOpenSSLGroups(raw) }
