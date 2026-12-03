// Package images holds the Dockerfiles of the stock OpenSSH images Pledge
// tests SSH configuration on when a repository ships no image of its own.
// They play the role clients/ plays for TLS: pinned, built locally, never
// pulled from a registry.
package images

import (
	"embed"
	"strings"
)

// Tags of the stock images. The versions were read from the running sshd
// (`sshd -V`) of each image when it was built:
//
//	9.6p1   Ubuntu 24.04 package    no mlkem768x25519-sha256, no ssh-mldsa44-ed25519
//	10.2p1  Ubuntu 26.04 package    mlkem768x25519-sha256 (default first), no ssh-mldsa44-ed25519
//	10.6p2  built from source       both
const (
	OpenSSH96  = "pledge/openssh:9.6p1"
	OpenSSH102 = "pledge/openssh:10.2p1"
	OpenSSH106 = "pledge/openssh:10.6p2"
)

// Default is the image configuration is tested on when nothing in the
// repository says which OpenSSH it runs on.
const Default = OpenSSH106

//go:embed */Dockerfile
var files embed.FS

// Dockerfile returns the Dockerfile of a stock image tag.
func Dockerfile(tag string) ([]byte, bool) {
	i := strings.LastIndex(tag, ":")
	if i < 0 {
		return nil, false
	}
	data, err := files.ReadFile(tag[i+1:] + "/Dockerfile")
	return data, err == nil
}

// NeedsSource reports whether the image is built from the OpenSSH source
// tree, which the caller must place in src/ of the build context.
func NeedsSource(tag string) bool { return tag == OpenSSH106 }
