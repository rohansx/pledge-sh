package stack

import (
	"reflect"
	"testing"

	"github.com/pledge-dev/pledge/internal/policy"
)

func TestOpenSSLGroups(t *testing.T) {
	for prof, want := range map[policy.Profile]string{
		policy.Aligned:    "X25519MLKEM768/secp384r1",
		policy.Compatible: "X25519MLKEM768/X25519:secp384r1",
		policy.Strict:     "X25519MLKEM768",
		policy.CNSA2:      "SecP384r1MLKEM1024/X25519MLKEM768/secp384r1",
	} {
		kx, _ := policy.ProfileKX(prof)
		if got := OpenSSLGroups(kx); got != want {
			t.Errorf("%s: %s, want %s", prof, got, want)
		}
	}
}

func TestParseOpenSSLGroups(t *testing.T) {
	g, tiers := ParseOpenSSLGroups("?X25519MLKEM768/*X25519:prime256v1")
	if !reflect.DeepEqual(g, []string{"X25519MLKEM768", "X25519", "P-256"}) || len(tiers) != 2 || len(tiers[1]) != 2 {
		t.Fatalf("%v %v", g, tiers)
	}
	g, tiers = ParseOpenSSLGroups("X25519MLKEM768:secp384r1")
	if len(tiers) != 1 || g[1] != "P-384" {
		t.Fatalf("%v %v", g, tiers)
	}
}
