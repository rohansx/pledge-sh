package realrepo

// Pinned repositories for the HAProxy and Apache httpd stacks.
var (
	// RustyIPHAProxy ships a haproxy.cfg and an Ansible template of it; both
	// pin classical curves with ssl-default-bind-curves.
	RustyIPHAProxy = Pin{"NetworkCats/rustyip", "88f9ea7eb915c8caf5db55d335f37424a1988dac"}
	// ShoeStringHAProxy lists the hybrid in the same tier as classical curves
	// (the silent fallback trap) in a config and two templates of it.
	ShoeStringHAProxy = Pin{"mnahkies/shoe-string-server", "de425ec55ff1d56290e68803afbb09e08fed8643"}
	// WPAppAPIApache pins classical curves with SSLOpenSSLConfCmd Curves in a
	// snippet that governs the site's TLS virtual host.
	WPAppAPIApache = Pin{"ployt0/wp_app_api", "e6f4fe0ae200cb892eb91b17a06c2be1f7ad37ef"}
	// JBlondApache has one policy with the fallback trap and one that pins
	// classical curves.
	JBlondApache = Pin{"JBlond/debian_build_apache24", "a58430e17df65206d1a09f5d4f553e0b3d6b374b"}
	// H5BPApache is a widely copied Apache boilerplate; its strict policy pins
	// X25519 with ECDHParameters.
	H5BPApache = Pin{"h5bp/server-configs-apache", "f9feb463fe136620ccde264b4cfbddfd8cd473b5"}
)
