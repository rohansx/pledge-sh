package openssh

import (
	"strings"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/sshcompat"
)

// Inventory collects what the compatibility report is built from: trusted
// host keys, authorized keys, pinned client settings, images with a known
// OpenSSH version, and server configurations.
func Inventory(r *repo.Repo) sshcompat.Inventory {
	sc := scan(r)
	var inv sshcompat.Inventory
	for _, k := range Keys(r) {
		if k.Kind == KindKnownHost {
			inv.KnownHosts = append(inv.KnownHosts, sshcompat.KnownHost{File: k.File, Line: k.Line, Hosts: k.Hosts, KeyType: k.KeyType})
		} else {
			inv.AuthorizedKeys = append(inv.AuthorizedKeys, sshcompat.AuthorizedKey{File: k.File, Line: k.Line, KeyType: k.KeyType,
				Algorithm: k.Algorithm, Comment: k.Comment, Source: k.Source})
		}
	}
	for _, s := range sc.sources {
		if s.server {
			continue
		}
		for _, d := range s.cfg.Dirs {
			switch d.Key {
			case "kexalgorithms", "hostkeyalgorithms", "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes":
				host := strings.TrimPrefix(d.Block, "Host ")
				if d.Block == "" {
					host = "*"
				}
				inv.ClientPins = append(inv.ClientPins, sshcompat.ClientPin{File: s.rel, Line: d.Line, Host: host, Keyword: d.Key, Value: d.Value})
			}
		}
	}
	serverImages := map[string]bool{}
	for _, u := range sc.units {
		srv := sshcompat.Server{File: u.root.rel, Line: 1, Version: u.version()}
		for _, key := range []string{"pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes"} {
			if _, d := u.effective(key); d != nil {
				srv.PubkeyAccepted, srv.Line = d.Value, d.Line
			}
		}
		inv.Servers = append(inv.Servers, srv)
		if u.df != nil {
			serverImages[u.df.Path] = true
		}
	}
	// Images that install an SSH client or server.
	for _, df := range sc.dfs {
		st, ok := df.Final()
		if !ok {
			continue
		}
		uses := serverImages[df.Path]
		for _, pkg := range df.Installs {
			if strings.HasPrefix(pkg, "openssh") || pkg == "ssh" {
				uses = true
			}
		}
		if !uses {
			continue
		}
		role := "client"
		if serverImages[df.Path] {
			role = "server"
		}
		inv.Images = append(inv.Images, sshcompat.Image{File: df.Path, Line: st.Line, Image: st.Image, Version: OpenSSHOfImage(st.Image), Role: role, Static: true})
	}
	for _, h := range keyHolders(r) {
		e := sshcompat.Holder{File: h.rel, Line: h.keys[0].line, Holder: h.holder, Source: h.source}
		for _, k := range h.keys {
			d := describeKey(k)
			if k.hybrid() {
				e.Hybrid = append(e.Hybrid, d)
			} else {
				e.Classical = append(e.Classical, d)
			}
		}
		inv.Holders = append(inv.Holders, e)
	}
	for _, k := range keygenSites(r) {
		inv.KeygenSites = append(inv.KeygenSites, sshcompat.KeygenSite{File: k.rel, Line: k.line, Tool: k.tool, KeyType: k.shownType(),
			Version: k.ro.Version, Where: k.ro.Source, Supported: keygenSupport(k)})
	}
	for _, s := range sc.sources {
		if s.server {
			continue
		}
		ep, ok := sc.clientEndpoint(s)
		if !ok {
			continue
		}
		f := classifyClient(finding.Finding{Endpoint: ep, Status: finding.StatusFixable}, ep)
		c := sshcompat.ClientConfig{File: ep.File, Line: ep.Line, Version: ep.StackVersion, Where: ep.Attrs["client_version_source"], Accepts: f.Status == finding.StatusReady}
		for _, pin := range strings.Split(ep.Attrs["pins"], "\n") {
			if p := strings.SplitN(pin, "|", 3); len(p) == 3 {
				c.Pins = append(c.Pins, "Host "+p[0]+": "+p[1]+" "+p[2])
			}
		}
		inv.Clients = append(inv.Clients, c)
	}
	return inv
}

// keygenSupport says whether a site's tool can generate the hybrid key
// type where it runs.
func keygenSupport(k keygenSite) string {
	v, known := versionNumber(k.ro.Version)
	switch {
	case isHybridKeygenType(k.keyType):
		return "yes (already generates it)"
	case k.tool == toolTerraform:
		return "no: the Terraform tls provider generates RSA, ECDSA and ED25519 keys only"
	case strings.HasSuffix(k.keyType, "-sk"):
		return "no: OpenSSH 10.6 has no security-key variant of ssh-mldsa44-ed25519"
	case known && v >= 1004 && v < policy.SSHMinHostKey:
		// Measured on builds of V_10_4_P1 and V_10_5_P1 (5 December 2026).
		return "no: ssh-keygen " + k.ro.Version + " accepts -t mldsa44-ed25519 but writes the experimental ssh-mldsa44-ed25519@openssh.com key, which OpenSSH 10.6 refuses to load (10.6 or newer)"
	case known && v < policy.SSHMinHostKey:
		return "no: ssh-keygen " + k.ro.Version + " has no mldsa44-ed25519 (10.6 or newer)"
	case !known:
		return "unknown: nothing in the repository says which OpenSSH runs it"
	case k.tool == toolKeypair:
		return "yes, with community.crypto 3.5.1 or newer and the ssh-keygen backend"
	}
	return "yes"
}

// CompatReport builds the compatibility report for a repository. Hosts are
// probed live only when addresses are passed.
func CompatReport(r *repo.Repo, probe []string) *sshcompat.Report {
	return sshcompat.Build(Inventory(r), sshcompat.Options{Probe: probe})
}
