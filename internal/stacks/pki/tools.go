package pki

// toolInfo says what is known about ML-DSA in one issuing tool. It is data:
// when a tool ships ML-DSA in a release that can be exercised, its row
// changes and nothing else does.
type toolInfo struct {
	Tool string
	// AutoTarget is true only when Pledge can both write the ML-DSA setting
	// and run the real tool offline to prove it.
	AutoTarget bool
	// Blocker completes the sentence "The policy asks for ML-DSA now, but ...".
	Blocker string
	Note    string
	Source  string
	Checked string
}

// ToolsChecked is the day the sources below were read.
const ToolsChecked = "2026-12-03"

var tools = []toolInfo{
	{Tool: toolOpenSSL, AutoTarget: true,
		Note:   "ML-DSA keys need OpenSSL 3.5 or newer wherever this command runs; the test used OpenSSL 3.5.5.",
		Source: "openssl list -signature-algorithms, pledge/client-openssl35:1", Checked: ToolsChecked},
	{Tool: toolOpenSSLCnf,
		Blocker: "default_bits in an OpenSSL configuration file can only state an RSA size; an ML-DSA key is chosen on the command line (-newkey ML-DSA-65), which this file does not control.",
		Source:  "openssl-req(1)", Checked: ToolsChecked},
	{Tool: toolCertManager,
		Blocker: "cert-manager has ML-DSA only on its main branch behind the alpha feature gate MLDSAPrivateKeys, which is off by default; the newest release tag seen was v1.21.3. No change is made until it is on by default in a release.",
		Source:  "https://github.com/cert-manager/cert-manager/blob/master/internal/controller/feature/features.go", Checked: ToolsChecked},
	{Tool: toolCFSSL,
		Blocker: "cfssl accepts mldsa44, mldsa65 and mldsa87 from v1.7.2, but Pledge cannot tell which cfssl version runs this file and cannot run cfssl in its sandbox to prove the edit, so no change is made.",
		Source:  "https://github.com/cloudflare/cfssl/blob/v1.7.2/csr/csr.go", Checked: ToolsChecked},
	{Tool: toolStepCA,
		Blocker: "step-ca's key library accepts ML-DSA key types on its main branch; which step-ca release ships it was not confirmed, and Pledge cannot run step-ca in its sandbox to prove the edit, so no change is made.",
		Source:  "https://github.com/smallstep/crypto/blob/master/keyutil/key.go", Checked: ToolsChecked},
	{Tool: toolTerraform,
		Blocker: "the Terraform tls provider generates RSA, ECDSA and ED25519 keys only; it has no ML-DSA algorithm.",
		Source:  "https://github.com/hashicorp/terraform-provider-tls/blob/main/internal/provider/types.go", Checked: ToolsChecked},
	{Tool: toolVault,
		Blocker: "whether Vault's PKI secrets engine issues ML-DSA keys is unknown: its API documentation was read and names no ML-DSA key type.",
		Source:  "https://github.com/hashicorp/vault/blob/main/website/content/api-docs/secret/pki/index.mdx", Checked: ToolsChecked},
	{Tool: toolACMPCA,
		Blocker: "AWS Private CA lists ML_DSA_44, ML_DSA_65 and ML_DSA_87 as key algorithms, but a private CA cannot run in Pledge's sandbox and whether the Terraform provider or CloudFormation version in use accepts the value was not confirmed, so no change is made.",
		Source:  "https://github.com/aws/aws-sdk-go-v2/blob/main/service/acmpca/types/enums.go", Checked: ToolsChecked},
	{Tool: toolX509, Blocker: "a committed certificate cannot be changed by an edit."},
}

func toolSupport(tool string) toolInfo {
	for _, t := range tools {
		if t.Tool == tool {
			return t
		}
	}
	return toolInfo{Tool: tool, Blocker: "whether " + tool + " supports ML-DSA is unknown."}
}
