package realrepo

// Repositories pinned for the authentication layer (version 3): certificate
// and CA key configuration, and token signing.
var (
	// cert-manager Certificates: two CAs on ECDSA P-256, an Issuer chain,
	// and leaf Certificates that leave privateKey unset (RSA-2048).
	MinioOperator = Pin{"minio/operator", "34dc3980190390f4ed2f4b4355dbcb936f667a10"}
	// A Helm-templated Certificate whose key type comes from values.yaml,
	// plus plain test manifests.
	IstioCSR = Pin{"cert-manager/istio-csr", "6fa651cae12baff4dd6272d94205f5695052c7f3"}
	// Terraform tls_private_key for a CA and a leaf, set through variables;
	// committed example certificates next to a committed private key.
	TerraformAWSVault = Pin{"hashicorp/terraform-aws-vault", "96afcb4ad7166182ef33398d54db5eaa9d1f79c3"}
	// Vault PKI in Terraform: a root on the default key type, roles on RSA-4096.
	LearnVaultPKI = Pin{"hashicorp-education/learn-vault-pki-engine", "d5552f03187ab35631f1050d5d0f89e30d8c2179"}
	// cfssl CSR JSON with RSA-2048 keys, and the certificates made from them.
	EtcdOperator = Pin{"coreos/etcd-operator", "13a1831f9744207b39733bbe91413ca2e389aa40"}
	// step-ca ca.json with provisioner keys on P-256.
	StepCertificates = Pin{"smallstep/certificates", "0626075584ac8cd560bcbe542fa46135ccc18b7e"}

	// Token signing.
	AppleAuthNode      = Pin{"ananay/apple-auth", "207e5253508cc06f9cce1239a38cd6fd9b2238ac"}                     // jsonwebtoken, ES256
	APNS2Go            = Pin{"sideshow/apns2", "65966ee917060789a2a4ccf5d695c424d4b59e29"}                        // golang-jwt, ES256
	GHInstallation     = Pin{"bradleyfalzon/ghinstallation", "c8d44a371b850463d299cfd87e5c07d5e6d1c467"}          // golang-jwt, RS256
	AppStorePython     = Pin{"apple/app-store-server-library-python", "e5ffded5c978668fdc1a0bba1c747c7a8017fd80"} // PyJWT, ES256
	PyGithub           = Pin{"PyGithub/PyGithub", "30aacf6c43b44513305d1d569493b926c8ab18f4"}                     // RS256 constant in Consts.py, read by Auth.py (PyJWT)
	Vas3kClub          = Pin{"vas3k/vas3k.club", "ec3887e6e9b1b6f9fa5bd5a7dafe736f0fb5f4e7"}                      // RS256 in Django settings, read by an Authlib module
	WebThingsGateway   = Pin{"WebThingsIO/gateway", "cec41bc3fc9b3549aa1c9d7ada91d373d93290ef"}                   // ES256 constant in ec-crypto.ts, read by models/jsonwebtoken.ts
	DellOmnia          = Pin{"dell/omnia", "1f359bfa9a02d0a05c690f153925700422683f26"}                            // RS256 as a dataclass field and an os.getenv default (PyJWT)
	Domeos             = Pin{"domeos/server", "d77518106edfbe925807abf940b03631c18fe3e1"}                         // jjwt: SignatureAlgorithm.forName("RS256")
	QiwenFile          = Pin{"qiwenshare/qiwen-file", "f15c0a35241838fb3b8ea435fc415b4ed255a6b9"}                 // jjwt: forName(jwtProperties.getHeader().getAlg()), jwt.header.alg = HS256 in application.properties
	Shoreline          = Pin{"tidepool-org/shoreline", "a8ed04ed4fbd5530311bd7eab136910d3f7f492d"}                // Go: current.Algorithm = "RS256", read by jwt.GetSigningMethod(config.Algorithm) in another package
	HasuraBackendPlus  = Pin{"nhost/hasura-backend-plus", "2713d00ddf8480d2ff66cb83f22af8170b142edd"}             // process.env.JWT_ALGORITHM || 'RS256' in a getter, read by a jose module
	PyAPNs2            = Pin{"Pr0Ger/PyAPNs2", "aac4bd3494670b8090774cb051798cfac5e0ed6a"}                        // PyJWT, ES256 through a constant
	RestaurantPlatform = Pin{"waiyanphyo-max/Restaurant-Platform", "56d36abfdc37e8bce0addcf4bd0ddf07d0fb386d"}    // Spring Security SignatureAlgorithm.valueOf(@Value("${...:ES256}") field)
	HelicalInsight     = Pin{"helicalinsight/helicalinsight", "d46bd1a87c2ea7a589e9f2e26f69d202cd849072"}         // jjwt forName(map.get("signing_algorithm")), HS256 in project.properties
	CserviceAPI        = Pin{"UndernetIRC/cservice-api", "da9cb6b0811fce16e0508dd1d9a9e57d148c796e"}              // Go: typed key service.jwt.signing_method, RS256 in config.yml.example, setDefault("HS256")
)
