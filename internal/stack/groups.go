package stack

import "github.com/pledge-dev/pledge/internal/probe"

// CanonicalGroup maps any accepted spelling to the canonical group name, or
// returns the input unchanged when it is not a known group.
func CanonicalGroup(s string) string {
	if g, ok := probe.ParseGroup(s); ok {
		return g.String()
	}
	return s
}
