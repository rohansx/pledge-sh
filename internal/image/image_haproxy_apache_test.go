package image

import "testing"

// The floating haproxy:3.0, haproxy:3.2 and httpd:2.4 tags were run and
// report OpenSSL 3.5 on Debian 13. A tag that names an older Debian release
// keeps that release's library; a patch-pinned tag is not guessed at.
func TestLookupHAProxyAndHTTPD(t *testing.T) {
	for ref, want := range map[string]string{
		"haproxy:3.0": "3.5.1", "haproxy:3.2": "3.5.1", "haproxy:3.0-bookworm": "3.0.15", "haproxy:2.8-bookworm": "3.0.15",
		"haproxy:3.0.5": "", "haproxy:2.8": "", "haproxy:3.2-alpine": "3.5.0",
		"httpd:2.4": "3.5.1", "httpd:2.4-bookworm": "3.0.15", "httpd:2.4.58": "", "httpd:2.4-alpine": "",
	} {
		f, ok := Lookup(ref)
		if !ok || f.LibraryVersion != want || f.Library != "OpenSSL" {
			t.Errorf("Lookup(%s) = %+v, %v; want library version %q", ref, f, ok, want)
		}
	}
	if f, _ := Lookup("haproxy:3.0.5"); f.Stack != "haproxy" || f.StackVersion != "3.0.5" {
		t.Errorf("%+v", f)
	}
	if f, _ := Lookup("httpd:2.4-bookworm"); f.Stack != "apache" || f.StackVersion != "2.4" {
		t.Errorf("%+v", f)
	}
}

func TestUpgradeHAProxyAndHTTPD(t *testing.T) {
	for ref, want := range map[string]string{
		"haproxy:2.8": "haproxy:3.2", "haproxy:2.8-bookworm": "haproxy:3.2", "haproxy:3.0-bookworm": "haproxy:3.0",
		"haproxy:3.0.5": "haproxy:3.0", "haproxy:2.8-alpine": "haproxy:3.2-alpine",
		"httpd:2.4-bookworm": "httpd:2.4", "httpd:2.4.58": "httpd:2.4",
	} {
		got, ok := Upgrade(ref)
		if !ok || got != want {
			t.Errorf("Upgrade(%s) = %s, %v; want %s", ref, got, ok, want)
		}
	}
	for _, ref := range []string{"haproxy:3.0", "haproxy:3.2", "haproxy:3.2-alpine", "httpd:2.4", "httpd:2.4-alpine"} {
		if got, ok := Upgrade(ref); ok {
			t.Errorf("Upgrade(%s) = %s, want none", ref, got)
		}
	}
}
