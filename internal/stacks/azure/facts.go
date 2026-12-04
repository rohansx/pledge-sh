package azure

// What Microsoft documents about post-quantum key exchange on its load
// balancers, read from primary sources on 3 December 2026. Nothing below is
// inferred, and where the documentation is silent this file says so instead
// of naming a policy.
//
// Sources:
//
//	[appgw] "TLS policy overview for Azure Application Gateway", ms.date 18 August 2026:
//	        https://learn.microsoft.com/azure/application-gateway/application-gateway-ssl-policy-overview
//	        read from its source at
//	        https://github.com/MicrosoftDocs/azure-docs/blob/a6ba86c1a2eeba5b2dc30cb1b9eaf3b29b97e5cf/articles/application-gateway/application-gateway-ssl-policy-overview.md
//	        (commit of 3 December 2026). learn.microsoft.com itself was unreachable.
//	[afd]   "TLS key exchange policy in Azure Front Door", ms.date 3 November 2026:
//	        https://learn.microsoft.com/azure/frontdoor/tls-key-exchange-policy
//	        read from articles/frontdoor/tls-key-exchange-policy.md at the same commit.
//	[tf]    The azurerm provider's reference for azurerm_application_gateway and
//	        azurerm_cdn_frontdoor_custom_domain:
//	        https://github.com/hashicorp/terraform-provider-azurerm/tree/2e814eb164334772110c0ec76e03480e842c991d/website/docs/r
//	        (commit of 3 December 2026).
//
// Application Gateway. [appgw] describes TLS policies as protocol versions
// and cipher suites, and nothing else. Neither that page nor any other of
// the 143 files under articles/application-gateway at that commit mentions
// post-quantum, ML-KEM, a hybrid, or a key exchange group. So there is NO
// CONFIRMED post-quantum policy name or setting for Application Gateway, and
// this stack proposes none. What [appgw] does establish is which policies
// can negotiate TLS 1.3 at all, which a hybrid needs: its table of predefined
// policies, and the sentences "The 2022 Predefined and CustomV2 policies that
// support TLS v1.3 are available only with Application Gateway V2 SKUs" and
// "The newer, stronger ciphers and TLSv1.3 support are only available with
// the CustomV2 policy."
//
// Front Door (Standard and Premium). [afd] documents a per-domain key
// exchange policy, separate from the TLS policy: "Standard" (SecP256r1MLKEM768,
// X25519MLKEM768, prime256v1, secp384r1, secp521r1) is "the default key
// exchange policy for new and existing profiles"; "Enhanced" has
// SecP256r1MLKEM768 but not X25519MLKEM768; "Custom" selects groups one by
// one. [afd] gives no ARM, Bicep, CLI or Terraform property for choosing the
// policy, and [tf] has no argument for it, so a repository cannot be seen to
// select Enhanced or Custom, and this stack writes nothing for Front Door.

// tls13 says whether a policy can negotiate TLS 1.3, per the table of
// predefined policies in [appgw] ("Enabled protocol versions").
var predefinedTLS13 = map[string]bool{
	"AppGwSslPolicy20150501":  false, // 1.0, 1.1, 1.2
	"AppGwSslPolicy20170401":  false, // 1.1, 1.2
	"AppGwSslPolicy20170401S": false, // 1.2
	"AppGwSslPolicy20220101":  true,  // 1.2, 1.3
	"AppGwSslPolicy20220101S": true,  // 1.2, 1.3
}

const (
	// Policy types of Application Gateway. [appgw] [tf]
	typePredefined = "Predefined"
	typeCustom     = "Custom"   // TLS 1.2 at most [appgw]
	typeCustomV2   = "CustomV2" // TLS 1.3 available [appgw]
)

// appgwSilent is the sentence every Application Gateway finding carries.
const appgwSilent = "Microsoft's TLS policy documentation for Application Gateway (dated 18 August 2026) lists protocol versions and cipher suites only: it names no key exchange group and no post-quantum policy or setting. " +
	"Pledge therefore cannot say whether this gateway negotiates X25519MLKEM768, and proposes no change"

// afdDocumented is what findings say about Front Door.
const afdDocumented = "Microsoft documents that Front Door Standard and Premium domains use the \"Standard\" key exchange policy by default, which includes X25519MLKEM768, and that a domain can be moved to an \"Enhanced\" or \"Custom\" policy that leaves it out. " +
	"The azurerm provider has no argument for that policy, so the repository cannot show which one this domain uses"

// notProved ends every finding.
const notProved = "Nothing was tested against Azure. Nominate a staging endpoint in .pledge/policy.yaml to have the handshake measured."
