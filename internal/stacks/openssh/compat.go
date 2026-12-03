package openssh

import (
	"strings"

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
	return inv
}

// CompatReport builds the compatibility report for a repository. Hosts are
// probed live only when addresses are passed.
func CompatReport(r *repo.Repo, probe []string) *sshcompat.Report {
	return sshcompat.Build(Inventory(r), sshcompat.Options{Probe: probe})
}
