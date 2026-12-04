package azure

import (
	"fmt"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/policy"
)

// Classify judges an Azure endpoint from its stored facts. Every finding is
// unverified: for Application Gateway the documentation is silent on key
// exchange, and for Front Door the documented default cannot be seen in the
// repository. Nothing is called fixable, because there is nothing confirmed
// to change it to.
func Classify(ep finding.Endpoint, _ *policy.Policy, _ policy.KX) finding.Finding {
	f := finding.Finding{Endpoint: ep, Status: finding.StatusUnverified, Code: finding.ManagedPolicy}
	switch {
	case ep.Attrs["unresolved"] != "":
		f.Message = fmt.Sprintf("Pledge cannot say which TLS policy applies to %s: %s. %s", ep.Name, ep.Attrs["unresolved"], notProved)
	case ep.Attrs["product"] == "front-door":
		f.Code = finding.Ready
		f.Message = fmt.Sprintf("%s is a Front Door custom domain. %s. %s", ep.Name, afdDocumented, notProved)
	case ep.Attrs["tls13"] == "no" && ep.Attrs["policy"] == "default":
		f.Code = finding.TLS12Only
		f.Message = fmt.Sprintf("%s sets no TLS policy and is deployed with API version %s. Microsoft documents that the default for API versions before 2023-02-01 is AppGwSslPolicy20150501, which enables TLS 1.2 at most, and a hybrid key exchange needs TLS 1.3. %s. %s",
			ep.Name, ep.Attrs["api_version"], appgwSilent, notProved)
	case ep.Attrs["tls13"] == "no":
		f.Code = finding.TLS12Only
		f.Message = fmt.Sprintf("%s uses the Application Gateway policy %s, which enables TLS 1.2 at most according to Microsoft's policy table, and a hybrid key exchange needs TLS 1.3. "+
			"Microsoft names AppGwSslPolicy20220101, AppGwSslPolicy20220101S and the CustomV2 type as the policies with TLS 1.3, but documents no key exchange group for any of them. %s. %s",
			ep.Name, ep.Managed, appgwSilent, notProved)
	case ep.Attrs["policy"] == "default" && ep.Attrs["api_version"] != "":
		f.Message = fmt.Sprintf("%s sets no TLS policy and is deployed with API version %s; Microsoft documents AppGwSslPolicy20220101 (TLS 1.2 and 1.3) as the default from API version 2023-02-01. %s. %s",
			ep.Name, ep.Attrs["api_version"], appgwSilent, notProved)
	case ep.Attrs["policy"] == "default":
		f.Message = fmt.Sprintf("%s sets no TLS policy. Microsoft documents that the default then depends on the API version the gateway was created with (AppGwSslPolicy20220101 from 2023-02-01, AppGwSslPolicy20150501 before), which the repository does not show. %s. %s",
			ep.Name, appgwSilent, notProved)
	case ep.Attrs["tls13"] == "unknown":
		f.Message = fmt.Sprintf("%s uses the Application Gateway policy %s, which Microsoft's table of predefined policies does not list. %s. %s", ep.Name, ep.Managed, appgwSilent, notProved)
	default:
		f.Message = fmt.Sprintf("%s uses the Application Gateway policy %s, which has TLS 1.3. %s. %s", ep.Name, ep.Managed, appgwSilent, notProved)
	}
	return f
}
