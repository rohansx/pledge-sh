// Package aws finds the security policy of AWS load balancer listeners in
// Terraform and CloudFormation, and rewrites it to a post-quantum policy.
// A load balancer cannot run in a container, so verification happens against
// a staging endpoint the customer nominates.
package aws

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

// Stack is the AWS load balancer implementation.
type Stack struct{}

func init() { stack.Register(Stack{}) }

// Name implements stack.Stack.
func (Stack) Name() string { return "aws-lb" }

// lit is one place a policy name is written: the byte range to replace.
type lit struct {
	file       string
	start, end int
	line       int
	value      string // "" when the text is not a policy name (null)
	bare       bool   // the range is a whole expression; write a quoted string
	via        string // how the listener reaches it; "" when written on the listener
	member     string // a CDK SslPolicy member standing for value; the text is the member
}

// site is a listener with what the recipe needs to edit it.
type site struct {
	ep         finding.Endpoint
	rel        string // file that declares the listener
	lits       []lit
	unset      bool
	unresolved string // why the policy could not be traced, if so
	expr       string // the untraced expression

	tf     *hclBlock // Terraform listener block
	tfData []byte
	props  *yaml.Node // CloudFormation Properties mapping
	doc    *ydoc

	cdk    bool   // a CDK listener with no sslPolicy
	cdkApp string // the cdk.json that governs it, if any
}

func tlsProtocol(p string) bool {
	p = strings.ToUpper(p)
	return p == "HTTPS" || p == "TLS"
}

// ---- Terraform ----

type tfFile struct {
	rel    string
	data   []byte
	blocks []*hclBlock
}

type tfModule struct {
	dir    string
	files  []*tfFile
	tfvars []*tfvarsFile // terraform.tfvars and *.auto.tfvars in this directory
	all    map[string]*tfModule
}

// tfvarsFile is a variable definitions file: top-level attributes only.
type tfvarsFile struct {
	rel   string
	data  []byte
	attrs []*hclAttr
}

// caller is a module block that calls a module through a local source.
type caller struct {
	m    *tfModule
	f    *tfFile
	b    *hclBlock
	name string // the module block's label
}

// callers lists the module blocks anywhere in the repository whose local
// source ("../modules/alb") is this module's directory.
func (m *tfModule) callers() []caller {
	var out []caller
	dirs := make([]string, 0, len(m.all))
	for d := range m.all {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)
	for _, d := range dirs {
		cm := m.all[d]
		for _, f := range cm.files {
			for _, b := range f.blocks {
				if b.Type != "module" || len(b.Labels) != 1 {
					continue
				}
				src := b.attr("source")
				if src == nil {
					continue
				}
				v, ok := hclLiteral(string(f.data[src.ExprStart:src.ExprEnd]))
				if !ok || !(strings.HasPrefix(v, "./") || strings.HasPrefix(v, "../")) {
					continue
				}
				if path.Clean(path.Join(d, v)) == m.dir {
					out = append(out, caller{cm, f, b, b.Labels[0]})
				}
			}
		}
	}
	return out
}

// lookup finds a variable's default or a local's definition in the module.
func (m *tfModule) lookup(kind, name string) (*tfFile, *hclAttr, bool) {
	for _, f := range m.files {
		for _, b := range f.blocks {
			switch {
			case kind == "var" && b.Type == "variable" && len(b.Labels) == 1 && b.Labels[0] == name:
				return f, b.attr("default"), true
			case kind == "local" && b.Type == "locals":
				if a := b.attr(name); a != nil {
					return f, a, true
				}
			}
		}
	}
	return nil, nil, false
}

// resolve traces an expression to the literal it evaluates to. It follows
// var.NAME to the variable's default and local.NAME to its definition, and
// gives a reason when it cannot go further.
func (m *tfModule) resolve(f *tfFile, a *hclAttr, via string, depth int) (l lit, unresolved string) {
	return m.resolveAt(f.rel, f.data, a, via, -1, depth)
}

// resolveAt is resolve over any file's bytes (a .tf or a .tfvars file),
// taking element idx of a list when idx >= 0.
//
// A variable takes, in Terraform's order: the argument of the module block
// that calls this module (when exactly one does), else, in a root module,
// a terraform.tfvars or *.auto.tfvars value, else its default.
func (m *tfModule) resolveAt(rel string, data []byte, a *hclAttr, via string, idx, depth int) (l lit, unresolved string) {
	expr := string(data[a.ExprStart:a.ExprEnd])
	start, end := a.ExprStart, a.ExprEnd
	if idx >= 0 {
		s, e, ok := listElem(expr, idx)
		if !ok {
			return lit{}, fmt.Sprintf("`%s` in %s line %d is not a list Pledge can index", expr, rel, a.Line)
		}
		expr, start, end = expr[s:e], a.ExprStart+s, a.ExprStart+e
	}
	if v, ok := hclLiteral(expr); ok {
		return lit{file: rel, start: start + 1, end: end - 1, line: 1 + strings.Count(string(data[:start]), "\n"), value: v, via: via}, ""
	}
	if expr == "null" {
		return lit{file: rel, start: start, end: end, line: a.Line, bare: true, via: via}, ""
	}
	kind, name, ix, ok := hclIndexRef(expr)
	if !ok || depth > 6 || (idx >= 0 && ix >= 0) {
		return lit{}, fmt.Sprintf("`%s` in %s line %d is an expression Pledge does not evaluate", expr, rel, a.Line)
	}
	if ix < 0 {
		ix = idx
	}
	step := fmt.Sprintf("%s.%s", kind, name)
	if ix >= 0 {
		step += fmt.Sprintf("[%d]", ix)
	}
	if via != "" {
		step = via + " -> " + step
	}
	df, def, found := m.lookup(kind, name)
	if !found {
		return lit{}, fmt.Sprintf("`%s.%s` is not defined in the module at %s", kind, name, m.dir)
	}
	if kind == "var" {
		switch cs := m.callers(); {
		case len(cs) > 1:
			var where []string
			for _, c := range cs {
				where = append(where, c.f.rel)
			}
			return lit{}, fmt.Sprintf("variable `%s` is set by whoever calls this module, and it is called from %d modules (%s); which one applies is not guessed", name, len(cs), strings.Join(where, ", "))
		case len(cs) == 1:
			c := cs[0]
			if arg := c.b.attr(name); arg != nil {
				return c.m.resolveAt(c.f.rel, c.f.data, arg, step+fmt.Sprintf(" -> module %q in %s", c.name, c.f.rel), ix, depth+1)
			}
			if def == nil {
				return lit{}, fmt.Sprintf("variable `%s` has no default in this module, and module %q in %s does not set it", name, c.name, c.f.rel)
			}
		default:
			for _, tv := range m.tfvars {
				for _, va := range tv.attrs {
					if va.Name == name {
						return m.resolveAt(tv.rel, tv.data, va, step+" -> "+tv.rel, ix, depth+1)
					}
				}
			}
		}
	}
	if def == nil {
		if kind == "var" {
			return lit{}, fmt.Sprintf("followed %s: variable `%s` has no default in the module at %s, and nothing in this repository sets it (no module block calls it with that argument, and no terraform.tfvars or *.auto.tfvars does), so the value is passed in when Terraform runs", step, name, m.dir)
		}
		return lit{}, fmt.Sprintf("`%s.%s` has no value in the module at %s", kind, name, m.dir)
	}
	return m.resolveAt(df.rel, df.data, def, step, ix, depth+1)
}

func scanTerraform(r *repo.Repo) []*site {
	modules := map[string]*tfModule{}
	var dirs []string
	for _, rel := range r.Files() {
		if !strings.HasSuffix(rel, ".tf") {
			continue
		}
		data, err := r.Read(rel)
		if err != nil {
			continue
		}
		blocks, err := parseHCL(data)
		if err != nil {
			continue
		}
		dir := path.Dir(rel)
		if modules[dir] == nil {
			modules[dir] = &tfModule{dir: dir, all: modules}
			dirs = append(dirs, dir)
		}
		modules[dir].files = append(modules[dir].files, &tfFile{rel, data, blocks})
	}
	for _, rel := range r.Files() {
		b := path.Base(rel)
		if m := modules[path.Dir(rel)]; m != nil && (b == "terraform.tfvars" || strings.HasSuffix(b, ".auto.tfvars")) {
			data, err := r.Read(rel)
			if err != nil {
				continue
			}
			if attrs, err := parseHCLAttrs(data); err == nil {
				m.tfvars = append(m.tfvars, &tfvarsFile{rel, data, attrs})
			}
		}
	}
	var sites []*site
	for _, dir := range dirs {
		m := modules[dir]
		for _, f := range m.files {
			for _, b := range f.blocks {
				if b.Type != "resource" || len(b.Labels) != 2 || (b.Labels[0] != "aws_lb_listener" && b.Labels[0] != "aws_alb_listener") {
					continue
				}
				pol, cert, proto := b.attr("ssl_policy"), b.attr("certificate_arn"), b.attr("protocol")
				tls := false
				if proto != nil {
					if l, why := m.resolve(f, proto, "", 0); why == "" && !l.bare {
						tls = tlsProtocol(l.value)
					} else {
						// The protocol is computed: a policy or certificate says TLS.
						tls = pol != nil || cert != nil
					}
				} else {
					tls = pol != nil
				}
				if !tls {
					continue
				}
				s := &site{rel: f.rel, tf: b, tfData: f.data}
				name := b.Labels[0] + "." + b.Labels[1]
				s.ep = finding.Endpoint{ID: finding.MakeID("aws-lb", f.rel, "tf/"+name), Name: name, File: f.rel, Line: b.Line,
					Attrs: map[string]string{"format": "terraform"}}
				if pol == nil {
					s.unset = true
				} else {
					s.ep.Line = pol.Line
					l, why := m.resolve(f, pol, "", 0)
					if why != "" {
						s.unresolved, s.expr = why, string(f.data[pol.ExprStart:pol.ExprEnd])
					} else {
						s.lits = []lit{l}
						if l.via != "" {
							s.ep.Sources = append(s.ep.Sources, finding.Source{Role: "policy", File: f.rel, Line: pol.Line,
								Text: "ssl_policy = " + string(f.data[pol.ExprStart:pol.ExprEnd])})
						}
					}
				}
				sites = append(sites, s)
			}
		}
	}
	return sites
}

// ---- CloudFormation ----

const cfnListener = "AWS::ElasticLoadBalancingV2::Listener"

func isCFNFile(rel string) bool {
	if strings.Contains("/"+rel, "/cdk.out/") {
		return false // generated; the source is the CDK program
	}
	for _, ext := range []string{".yaml", ".yml", ".json", ".template"} {
		if strings.HasSuffix(rel, ext) {
			return true
		}
	}
	return false
}

// cfnValues collects the literal values a property can take. It follows Ref
// to a parameter's Default and both branches of Fn::If.
func cfnValues(d *ydoc, root, n *yaml.Node, rel, via string, depth int) (lits []lit, unresolved string) {
	n = deref(n)
	if n == nil || depth > 4 {
		return nil, "the value is nested too deeply to trace"
	}
	ref := func(name string) ([]lit, string) {
		if name == "AWS::NoValue" {
			return nil, ""
		}
		def := mapPath(root, "Parameters", name)
		if def == nil {
			return nil, fmt.Sprintf("`Ref %s` is not a parameter of this template", name)
		}
		_, dv := mapGet(def, "Default")
		if dv == nil {
			return nil, fmt.Sprintf("parameter `%s` has no Default, so the value is supplied when the stack is deployed", name)
		}
		step := "parameter " + name
		if via != "" {
			step = via + " -> " + step
		}
		return cfnValues(d, root, dv, rel, step, depth+1)
	}
	branches := func(seq *yaml.Node) ([]lit, string) {
		seq = deref(seq)
		if seq == nil || seq.Kind != yaml.SequenceNode || len(seq.Content) != 3 {
			return nil, "a malformed Fn::If"
		}
		var out []lit
		for _, b := range seq.Content[1:] {
			ls, why := cfnValues(d, root, b, rel, via, depth+1)
			if why != "" {
				return nil, why
			}
			out = append(out, ls...)
		}
		return out, ""
	}
	switch {
	case n.Kind == yaml.ScalarNode && n.Tag == "!Ref":
		return ref(n.Value)
	case n.Kind == yaml.SequenceNode && n.Tag == "!If":
		return branches(n)
	case n.Kind == yaml.ScalarNode && !strings.HasPrefix(n.Tag, "!!") && n.Tag != "":
		return nil, fmt.Sprintf("`%s %s` on line %d is an intrinsic function Pledge does not evaluate", n.Tag, n.Value, n.Line)
	case n.Kind == yaml.ScalarNode:
		s, e, ok := d.scalarSpan(n)
		if !ok {
			return nil, fmt.Sprintf("the value on line %d cannot be edited in place", n.Line)
		}
		return []lit{{file: rel, start: s, end: e, line: n.Line, value: n.Value, via: via}}, ""
	case n.Kind == yaml.MappingNode && len(n.Content) == 2:
		switch n.Content[0].Value {
		case "Ref":
			return ref(scalarText(n.Content[1]))
		case "Fn::If":
			return branches(n.Content[1])
		}
	}
	return nil, fmt.Sprintf("the value on line %d is an intrinsic function Pledge does not evaluate", n.Line)
}

func scanCFNFile(rel string, data []byte) []*site {
	if !strings.Contains(string(data), cfnListener) {
		return nil
	}
	doc, err := parseYAML(data)
	if err != nil {
		return nil
	}
	var sites []*site
	for _, root := range doc.roots() {
		res := mapPath(root, "Resources")
		if res == nil || res.Kind != yaml.MappingNode {
			continue
		}
		for i := 0; i+1 < len(res.Content); i += 2 {
			id, def := res.Content[i], deref(res.Content[i+1])
			if scalarText(mapPath(def, "Type")) != cfnListener {
				continue
			}
			pk, props := mapGet(def, "Properties")
			props = deref(props)
			if props == nil || props.Kind != yaml.MappingNode {
				continue
			}
			polKey, pol := mapGet(props, "SslPolicy")
			_, proto := mapGet(props, "Protocol")
			tls := false
			if protos, why := cfnValues(doc, root, proto, rel, "", 0); why == "" {
				for _, p := range protos {
					tls = tls || tlsProtocol(p.value)
				}
			} else {
				tls = polKey != nil || hasKey(props, "Certificates")
			}
			if !tls {
				continue
			}
			s := &site{rel: rel, props: props, doc: doc}
			s.ep = finding.Endpoint{ID: finding.MakeID("aws-lb", rel, "cfn/"+id.Value), Name: id.Value, File: rel, Line: pk.Line,
				Attrs: map[string]string{"format": "cloudformation"}}
			if polKey == nil {
				s.unset = true
			} else {
				s.ep.Line = polKey.Line
				lits, why := cfnValues(doc, root, pol, rel, "", 0)
				switch {
				case why != "":
					s.unresolved, s.expr = why, "SslPolicy on line "+fmt.Sprint(polKey.Line)
				case len(lits) == 0:
					s.unset = true // every branch is AWS::NoValue
				default:
					s.lits = lits
					if lits[0].via != "" {
						s.ep.Sources = append(s.ep.Sources, finding.Source{Role: "policy", File: rel, Line: polKey.Line, Text: "SslPolicy"})
					}
				}
			}
			sites = append(sites, s)
		}
	}
	return sites
}

func hasKey(m *yaml.Node, key string) bool {
	k, _ := mapGet(m, key)
	return k != nil
}

// finish fills the endpoint from what was traced.
func (s *site) finish() {
	ep := &s.ep
	ep.Layer, ep.Stack, ep.Direction = "tls", "aws-lb", finding.Inbound
	policy := ""
	switch {
	case s.unresolved != "":
		// Traced no further: the engine reports this as a blocker.
		ep.Templated, ep.GroupsRaw, ep.TLS13 = true, s.expr, true
		ep.Attrs["unresolved"] = s.unresolved
		return
	case s.unset:
		policy = DefaultPolicy
		ep.Attrs["policy_source"] = "no policy is set on this listener; the CLI, CloudFormation, CDK and Terraform then apply " + DefaultPolicy
		if s.cdk {
			ep.Attrs["policy_source"] = "no sslPolicy is set on this CDK listener and the feature flag " + cdkPQFlag + " is not on; Pledge records the AWS default " + DefaultPolicy + ", while aws-cdk's own description of the flag says RECOMMENDED_TLS (ELBSecurityPolicy-TLS13-1-2-2021-06) applies"
		}
	default:
		// The listener is judged by the weakest policy it can resolve to.
		target := s.lits[0]
		for _, l := range s.lits {
			if !IsPQ(l.value) {
				target = l
				break
			}
		}
		policy = target.value
		if policy == "" {
			policy = DefaultPolicy
			ep.Attrs["policy_source"] = "the policy resolves to null (" + target.via + "), so " + DefaultPolicy + " applies"
		}
		ep.File, ep.Line = target.file, target.line
		via := "ssl_policy"
		if s.props != nil {
			via = "SslPolicy"
		}
		if target.member != "" {
			via = "SslPolicy." + target.member
		}
		if target.via != "" {
			via = target.via
		}
		ep.Sources = append(ep.Sources, finding.Source{Role: "policy", File: target.file, Line: target.line, Text: policy, Via: via})
	}
	ep.Attrs["policy"] = policy
	ep.TLS13 = IsPQ(policy) || strings.Contains(policy, "TLS13")
	if IsPQ(policy) {
		ep.GroupsRaw = "post-quantum policy " + policy
		return
	}
	ep.Managed = policy
	ep.GroupsRaw = "managed policy " + policy
}

func scan(r *repo.Repo) []*site {
	sites := scanTerraform(r)
	for _, rel := range r.Files() {
		if !isCFNFile(rel) {
			continue
		}
		data, err := r.Read(rel)
		if err != nil {
			continue
		}
		sites = append(sites, scanCFNFile(rel, data)...)
	}
	for _, rel := range r.Files() {
		if !isCDKSource(rel) {
			continue
		}
		if data, err := r.Read(rel); err == nil {
			sites = append(sites, scanCDKFile(r.Read, r.Files(), rel, data)...)
		}
	}
	for _, s := range sites {
		s.finish()
	}
	sort.SliceStable(sites, func(i, j int) bool {
		if sites[i].rel != sites[j].rel {
			return sites[i].rel < sites[j].rel
		}
		return sites[i].ep.Name < sites[j].ep.Name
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
	return nil, fmt.Errorf("aws-lb: endpoint %s no longer exists in the working copy", id)
}
