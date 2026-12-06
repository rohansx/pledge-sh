# What works, what was verified, and what was not

Last updated 4 December 2026. "Verified" below means a test in this repository ran it and passed; it names the real repository where one was used.

## Evaluation set

`pledge eval` runs 168 cases: 125 on 106 real repositories pinned by commit, and 43 on seeded trees. Each case states the outcome a careful engineer would expect (fixed, ready, blocked or unverified) and is scored by the harness, never by a model's claim. 96 cases expect a fix; 72 expect something else.

Last full run, all 158 in one go (5 December 2026, after the ingress-nginx release table was measured on the real controller images): **158 of 158 correct, 0 unsafe**, 1010 seconds; the 159th case, `go-godebug-outbound-grafana-zabbix`, was added afterwards and run with the other Go cases (11 of 11 correct), with no model configured (recipes and deterministic tracing only). The 160th and 161st, the Helm values backend cases (EndoriumFort-CE and a seeded chart), were written before the first run and agreed on it, as did the 162nd (toboshii/home-ops, a Flux HelmRelease). The 20 Kubernetes backend cases had been added since the previous full run (138 of 138 on 4 December); the 4 BackendTLSPolicy cases, expectations written first, agreed on the first run. The 30 cases added on 4 December (19 SSH user-key and client-config, 11 outbound Java, Rust and Envoy) had their expectations written before the engine ran; 4 disagreed on the first run, 3 were engine bugs fixed with tests, and one expectation was corrected with the reason recorded in the case.

How the expectations were written matters more than the score:

- The first 42 cases were written after watching the stack behave. Their first nginx run scored 7 of 10 and found two real bugs, both fixed: the server-log cross-check compared the wrong group under the `cnsa2` profile, and the `strict` profile failed its own proof because TLS 1.2 clients can no longer connect once no classical group is kept.
- 42 cases in `cases_more.go` (33 on 30 newly pinned repositories, 9 seeded) had their outcome written down from reading the repository before the engine ran. **First run: 31 of 42 agreed, 11 disagreed, 2 of them unsafe** (a change where none was right). The engine was wrong in 9 of the 11, and all 9 were fixed with unit tests; no expectation was changed to match the engine:
  - nginx: a server with no `ssl_ecdh_curve` could never be fixed (the endpoint lost its identity once the recipe added the line), and a Jinja macro call on its own line made the whole file unreadable.
  - Apache: the two arms of a Jinja `if`/`else` were read as a sequence where the last list wins. One arm was never seen; the other, kept classical by its author for hosts on OpenSSL 3.0, was "fixed" with a group that stops httpd there (unsafe). Arms are now separate endpoints, and an arm left classical beside one that lists the hybrid is blocked.
  - OpenSSH: a config written for Ubuntu 16.04 (named in its path, no Dockerfile) was given `mlkem768x25519-sha256`, which stops OpenSSH 7.2 (unsafe); the release named in a path now decides. A `KexAlgorithms` line written as one Jinja expression was not traced to its Ansible default.
  - Kubernetes: `ssl-ecdh-curve` in Helm values outside `controller.config` was not detected (two repositories).
  - Python: a cipher list of RSA-only suites made every TLS 1.2 test handshake fail against the ECDSA test certificate, and a correct fix was then rejected.
  - The other 2 of the 11 were the expectation's fault. One pointed at the wrong file: Go reports a `godebug tlsmlkem=0` line as an endpoint at `go.mod`, not at the server. One expected "blocked" for a distroless Java 17 image that cannot start a test server; by Pledge's own rule that is "unverified". (Reading the JDK version from a distroless image name was added on the way.)
- One more case in that file (Envoy 1.25.1 from the repository's own Dockerfile) was written after seeing the engine's answer.

Fixed since, each with a unit test: a Go server governed by `godebug tlsmlkem=0` is now reported as `KX-PQ-DISABLED` naming the flag, not as a classical pin (new case `go-godebug-off-server-endpoint`); moving a Terraform `tls_private_key` between RSA and ECDSA removes the `rsa_bits` or `ecdsa_curve` line the new algorithm ignores, when it is written in the resource itself (a value read from a variable is left, since other resources may read it); a classical list alone in a template arm whose condition tests a version or release is blocked; and each Apache template arm is judged and edited with the `SSLProtocol` of its own arm. Still open: the version-test match is a pattern over the condition text, so a version check hidden behind a variable name without "version", "release" or "_ver" in it is not recognised.

## Version 1: TLS key exchange

| Stack | Verified on real repositories | Proof |
|---|---|---|
| nginx | h5bp/server-configs-nginx | Whole config or fragment on nginx 1.29 / OpenSSL 3.5; base image upgrade from Ubuntu 24.04 and nginx:1.27; Helm value traced to `values.yaml` |
| HAProxy | NetworkCats/rustyip, mnahkies/shoe-string-server | The repository's own config on haproxy:3.2; Jinja template by extraction |
| Apache httpd | ployt0/wp_app_api, JBlond/debian_build_apache24, h5bp/server-configs-apache | Snippet in a minimal httpd 2.4 |
| Envoy | madhon/KongGatewayDemo, EternisAI/enchanted-proxy | The repository's bootstrap on Envoy 1.37 |
| Kubernetes ingress | NickKeller/NginxIngressController, sergelogvinov/gitops-examples | The directives on the controller's own published image when the repository names a release in the measured table, else on stock nginx. **The controller's Go process and templates are never run.** |
| Go services | orkunkaraduman/go-httpproxy, go-fed/testsuite | The repository's own program compiled and started, or a generated server with the same settings |
| Node.js | 0xdbe-example/nodejs-https-server, millix/millix-node | The `ecdhCurve` option extracted into a small server on node:24 (OpenSSL 3.5); a Dockerfile on Node.js 20 is moved to a newer base image |
| Python | mammon-ircd/mammon, ecog-io/iso15118, hivesolutions/netius | `set_ecdh_curve` rewritten to `set_groups` and run on python:3.15; a context shared by a server and a client is blocked |
| Java (JSSE) | langsot/app-dating, cloudfoundry/credhub | `jdk.tls.namedGroups` on Temurin 25 and 27. Fixed only under the `strict` profile; see below |
| Rust (rustls) | svenstaro/miniserve, static-web-server/static-web-server | A generated server pinned to the repository's rustls version, provider and group list, built with cargo on the worker host and run in a container. **The repository's own binary is never built**, so a fix proves what rustls negotiates, not that the project compiles on the new provider |
| Caddy | x86pup/infrastructure | The curves and protocol settings on caddy:2 |
| Traefik | Holi0317/homeserver-compose, vahempio/PKI-Traefik-mTLS | The TLS option on traefik:v3 |
| AWS load balancers | hashicorp/terraform-aws-terraform-enterprise-hvd, cloudposse/terraform-aws-alb, widdix/aws-cf-templates, Intai/xianbridal-co-nz | Detection and exact edits. **Never proved against AWS**: without a staging endpoint the outcome is "unverified". |

Measured facts worth knowing:

- On OpenSSL 3.5 (nginx, HAProxy, Apache), `X25519MLKEM768:secp384r1` is a silent fallback trap; `X25519MLKEM768/secp384r1` is not.
- Envoy 1.37 treats `ecdh_curves` order as strict preference and refuses to start with `SecP384r1MLKEM1024`, so the `cnsa2` profile is blocked there.
- Caddy 2.11 and Traefik 3.8 defaults negotiate the hybrid but accept classical-only clients the `aligned` profile refuses.
- JSSE has no preference tiers and never asks a client to retry with the hybrid, so the `aligned` profile cannot be met on Java: the outcome is a blocker. A hybrid-only list (`strict`, TLS 1.2 disabled) passes.
- rustls 0.23 on the ring provider has no ML-KEM. On aws-lc-rs the hybrid is negotiated, but the provider's default list still accepts X25519, P-256 and P-384, and no Cargo feature narrows it: the `aligned` and `strict` profiles are met only through a `kx_groups` list in code. miniserve is therefore blocked under the default policy and fixed under `compatible` with a P-256 exception.
- On Go 1.24 an explicit curve list does not override `GODEBUG=tlsmlkem=0`; on Go 1.27 it does.

Not done or not verified in version 1:

- **Outbound (client) TLS** in Go, Node.js, Python, Java, Rust and Envoy upstream clusters, and Kubernetes backend TLS (ingress-nginx `backend-protocol: HTTPS` and `GRPCS`, Envoy Gateway `backendTLS`, Gateway API `BackendTLSPolicy` under Envoy Gateway), is now proved by extraction; see the section "Outbound (client) TLS". Still "unverified": a `BackendTLSPolicy` in a repository that does not show which Gateway controller implements it, a Java client behind the BouncyCastle JSSE provider, and a setting whose side cannot be told.
- The AWS post-quantum policy names were checked on 3 December 2026 against the `SslPolicy` enum of the AWS CDK (AWS's own repository), not against the AWS user guide, which could not be fetched from this environment. The Terraform edit on terraform-aws-terraform-enterprise-hvd passes `terraform validate` (Terraform 1.14, hashicorp/aws 5.100.0, 5 December 2026; gated on `PLEDGE_TERRAFORM=1`). That shows the module still plans, not that the name is right: validate also accepts `ELBSecurityPolicy-NOPE`. Both names Pledge writes exist. Two things that check showed and that were left as they are: the FIPS policy Pledge writes (`ELBSecurityPolicy-TLS13-1-2-FIPS-PQ-2025-09`) is not the one AWS recommends for FIPS (`ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09`), and a TLS 1.3-only post-quantum policy exists (`ELBSecurityPolicy-TLS13-1-3-PQ-2025-09`) that Pledge's list does not use.
- Google Cloud and Azure load balancers: found and explained, see the next section. Nothing is proved against either cloud.
- GitLab and Bitbucket Cloud: built, but they have never met the real services; see "GitLab and Bitbucket Cloud" below.
- An endpoint with no group list and an unknown TLS library is reported as "unverified", not "ready", until a fix job tests it.

## Google Cloud and Azure load balancers

**Nothing in this section was proved against Google Cloud or Azure.** No handshake was made with a load balancer of either cloud, no Terraform was planned or applied, and no gcloud or az command was run against a project. What is verified is detection, the exact bytes of the one edit the Google stack can make, and the engine's outcomes, on real repositories pinned by commit. The staging path was exercised only against a local Go TLS server standing in for a load balancer.

What the providers document (read 3 December 2026; the sources and commits are cited in `internal/stacks/gcp/facts.go` and `internal/stacks/azure/facts.go`):

| Product | What is documented | Can a repository control it? |
|---|---|---|
| Google Cloud load balancers that use SSL policies | No named post-quantum policy or profile exists. One SSL policy setting, `post_quantum_key_exchange` (`DEFAULT`, `ENABLED`, `DEFERRED`), decides whether X25519MLKEM768 is negotiated with clients that offer it. `DEFAULT`, and a target proxy with no SSL policy, "disallows X25519MLKEM768 key exchange before October 2026, and allows it afterward"; `DEFERRED` disallows it until October 2027. | Yes: the Terraform argument (hashicorp/google 7.34.0 or later) and the gcloud flag `--post-quantum-key-exchange`. Config Connector's `ComputeSSLPolicy` has no such field. |
| Azure Application Gateway | **Nothing.** Microsoft's TLS policy page (dated 18 August 2026) lists protocol versions and cipher suites only; no page of the Application Gateway documentation mentions post-quantum, ML-KEM or a key exchange group. | Not known. Pledge proposes no policy name. |
| Azure Front Door Standard and Premium | A per-domain key exchange policy: "Standard" (the default for new and existing profiles) includes X25519MLKEM768 and SecP256r1MLKEM768; "Enhanced" drops X25519MLKEM768; "Custom" selects groups. | Not from Terraform: the azurerm provider has no argument for it, and Microsoft's page names no ARM or Bicep property. |

Sources are Google's published Compute API definition, the Terraform providers' reference pages, the installed gcloud's own help, and the source of Microsoft's documentation on GitHub. The documentation sites themselves (docs.cloud.google.com, learn.microsoft.com, docs.aws.amazon.com) could not be reached from this environment.

| Stack | Finds | Verified on real repositories | What happens |
|---|---|---|---|
| `gcp-lb` | `google_compute_ssl_policy` and `google_compute_region_ssl_policy`, the target HTTPS and SSL proxies that use them, `gcloud compute ssl-policies create/update` in shell scripts, Config Connector `ComputeSSLPolicy` | sigstore/terraform-modules, GoogleCloudPlatform/pi-delivery, katago/katago-server, GoogleCloudPlatform/pubsec-declarative-toolkit | Reported as "unverified", with what Google documents for the setting found. `DEFERRED` is the only finding marked fixable (`KX-PQ-DISABLED`). With a staging endpoint, the baseline is measured there and the change (`ENABLED`) is proposed only where the file says `DEFERRED` or the measurement shows the hybrid was not negotiated. A proxy whose policy is defined in another module is a blocker. |
| `azure-lb` | `azurerm_application_gateway` `ssl_policy` (gateway and `ssl_profile`), `Microsoft.Network/applicationGateways` `sslPolicy` in ARM JSON templates, `azurerm_cdn_frontdoor_custom_domain` | end-of-game/hub-and-spoke-aks, 24may/aks-argo, hmcts/terraform-module-applicationgateway (Application Gateway in Terraform only) | Reported as "unverified", never changed. A policy that stops at TLS 1.2 per Microsoft's table is `KX-TLS12-ONLY`; the rest are `KX-MANAGED-POLICY` with a message that says the documentation is silent. With a staging endpoint the baseline is measured; a failure ends as a blocker with no diff. |

`pledge eval` gained 10 cases for these stacks (8 on 7 real repositories, 2 seeded). Their expected outcomes are "unverified" (8) and "blocked" (2); all 10 score correct. They are included in the counts at the top of this file.

Not done or not verified:

- ARM templates and Front Door custom domains were tested on seeded files only, not on a real repository. Bicep, Deployment Manager templates, Front Door (classic), `az` commands in scripts and Application Gateway for Containers are not read at all.
- The Google edit has never been applied to a real load balancer. The edit itself passes `terraform validate` (Terraform 1.14, measured 5 December 2026: provider 7.33.0 rejects `post_quantum_key_exchange`, 7.34.0 accepts it). This test is gated on `PLEDGE_TERRAFORM=1`. Pledge now reads the module's `required_providers` and `.terraform.lock.hcl`. When the pin cannot reach 7.34.0, the fix is blocked and the blocker names the constraint and the change to make; Pledge does not upgrade the provider. pi-delivery pins `~> 4.47.0`, and its edit is now blocked: before this check, that edit would have stopped the module from planning. A pin that only the lock file holds below 7.34.0 gets a `terraform init -upgrade` note. A pin set in a parent module, or through `terraform.required_providers` outside the module's own directory, is not read.
- Which Google Cloud load balancer types honour the setting was not confirmed beyond gcloud's own description ("SSL policies are used by Application Load Balancers and proxy Network Load Balancers").
- A gateway's `ssl_policy` built by a `dynamic` block, and any policy passed in through a module variable with no default, is not traced: the outcome is a blocker.
- Whether an Application Gateway negotiates X25519MLKEM768 under any policy is unknown to Pledge. If Microsoft documents it, `internal/stacks/azure/facts.go` is the one place to record it.

## Outbound (client) TLS

Written 4 December 2026. Finding `KX-CLIENT-PINNED` on a Go, Node.js or Python endpoint now goes through the same loop as a server: baseline, fix, proof.

How it is proved. The harness is turned around: Pledge generates a small client that carries the endpoint's TLS settings (Go: `CurvePreferences`, `MinVersion`, `MaxVersion` and the GODEBUG settings that apply; Node.js: `ecdhCurve`, `minVersion`, `maxVersion`, `secureProtocol`, `ciphers`, `sigalgs` and `--tls-min/max` flags; Python: `set_ecdh_curve`/`set_groups`, the protocol constant, `minimum_version`, `maximum_version`, `OP_NO_TLSv1_3`, `set_ciphers`). The client runs in a container on the job's internal network, which has no route out, and connects to test servers that Pledge itself runs on that network's gateway address. Each server records the ClientHello bytes (the `supported_groups` list in order and the key shares sent) and what was negotiated. The suite, `internal/harness/client.go`, is C1 to C7:

| Test | What it checks |
|---|---|
| C1 | The hybrid is offered, and negotiated with a server that supports every group |
| C2 | The first ClientHello carries a key share for the hybrid, so no retry is needed |
| C3 | A server that supports only the policy's hybrids is reached |
| C4 | A server with classical groups only is reached when the profile keeps a classical group, and out of reach when it keeps none |
| C5 | The offered list is the profile's list, hybrids first |
| C6 | A TLS 1.2 server with an RSA certificate: unchanged from the baseline, or out of reach when the policy says so |
| C7 | A TLS 1.2 server with a P-256 ECDSA certificate: held to the baseline when the profile keeps P-256, otherwise recorded and reported |

Verified on real repositories, each pinned by commit in `internal/realrepo/pins_clients.go`:

| Stack | Repository | What ran | Result |
|---|---|---|---|
| Go | sentriz/gonic, `listenbrainz/listenbrainz.go` | Generated client compiled with golang:1.27 (go1.27.4), **in place of the repository's golang:1.27-alpine3.24**, which could not be pulled here | Pin confirmed (X25519 negotiated; offers X25519, P-256, P-384); fixed in one attempt |
| Go | opentofu/get.opentofu.org, `releases-generator/github/github.go` | Generated client compiled with golang:1.24 (go1.24.13); the repository names no toolchain | Pin confirmed; the first edit failed C1 because `go 1.21` in go.mod keeps the hybrid off; fixed on the second attempt, which also sets `go 1.24.0` |
| Go | mintel/dex-k8s-authenticator, `main.go` | Generated client compiled with golang:1.24, **in place of the repository's golang:1.16.4-alpine3.13**. Go 1.16 itself was never run | Pin confirmed on Go 1.24; the change moves the Dockerfile to golang:1.24-alpine (an image that was not pulled either), the curve list and the go line |
| Node.js | andersdissing/Mercedes-Benz-homey-app, `lib/websocket.js` | Generated `tls.connect` client on node:24-slim (OpenSSL 3.5.9). The agent's cipher list is built with `join(':')` and was not carried | Pin confirmed (X25519); fixed in one attempt |
| Python | mims-harvard/ToolUniverse, `src/tooluniverse/pubmed_utils_tool.py` | Baseline on python:3.13-slim, **standing in for the repository's python:3.12-slim**; proof on python:3.15-slim, which the change selects | Pin confirmed (P-256 only); fixed in one attempt, Dockerfile moved to python:3.15-slim |

The evaluation set gained eight cases for this, `client-*` in `internal/eval/cases_clients.go`: five on the repositories above and three seeded. Run on their own they scored 8 of 8 correct, 0 unsafe. They are not counted in the totals at the top of this file, which describe an earlier full run.

Seeded trees (no real repository): the strict profile on a Go client, a Node.js curve read from the environment (blocked), and a Python client with no Python version in the tree on python:3.13 (blocked).

Measured facts:

- A Node.js 24 or Python 3.15 client (OpenSSL 3.5.9) given `X25519MLKEM768/secp384r1` sends one key share, for the hybrid, and falls back to P-384 after a retry against a classical-only server.
- The same client then refuses a TLS 1.2 server whose certificate has a P-256 ECDSA key (`tls12_check_peer_sigalg: wrong curve`), because OpenSSL ties the certificate's curve to the group list under TLS 1.2. An RSA certificate is still accepted. Under `aligned` and `compatible`, which drop P-256, this is reported in the pull request ("Servers that go out of reach") and does not fail the proof. Go clients are not affected.
- A Go client ignores the order of `CurvePreferences`: given the `cnsa2` list it still sends its key share for X25519MLKEM768, so a server that supports both hybrids settles on the smaller one. The suite reports that as C1 and C2 failing, so a Go client cannot be fixed under `cnsa2`; it ends as a blocker.
- On Go 1.24 with a go line below 1.24 an explicit list does not bring the hybrid back for a client either.

Not verified, and limits a reviewer should know:

- **No server that any of these clients really talks to was contacted.** The proof shows what the client offers and how it behaves against Pledge's test servers. Two of the real pins (gonic, ToolUniverse) were added on purpose because a peer rejected the hybrid ClientHello; the fix removes that workaround, and only the pull request note says so.
- The application is never started and its own code is never run. Only the listed TLS settings are carried; certificate verification settings, client certificates, proxies and options computed at run time are not.
- The client's HTTP library is not used: a Node.js `https.Agent` or a Python `requests` adapter is tested as a plain TLS client with the same settings.
- An outbound GODEBUG setting with no client configuration of its own (`tlsmlkem=0` in a Dockerfile or go.mod of a program that only dials out) is now proved on Go's default client built with the setting (an `http.Get`, or a `tls.Config` without `CurvePreferences`), so the finding is confirmed by a handshake. Removing the flag brings the hybrid back but leaves Go's own list (measured on Go 1.24: `X25519MLKEM768, X25519, P-256, P-384, P-521`), and there is no single `tls.Config` to set the profile's list in, so the job ends blocked, saying both. Real case: grafana/grafana-zabbix, whose go.mod switches the hybrid off on purpose (eval case `go-godebug-outbound-grafana-zabbix`, expectation written first, correct on the first run). Before 5 December this ended as "unverified".
- The test servers listen on the job network's gateway address, so the worker must share a network namespace with the Docker daemon. Other runtimes (gVisor, Firecracker) were not tried.
- Where a test image was named in place of the repository's own, the repository's image was never run. The rig note in each record names the image used.

### Java, Rust and Envoy clients

Added 4 December 2026, the same day, with the same suite. Pins are in `internal/realrepo/pins_outbound.go`, cases in `internal/eval/cases_outbound.go`.

| Stack | What runs as the client | What is carried |
|---|---|---|
| Java | A generated `PledgeClient.java` (an `SSLSocket` from an `SSLContext` of protocol TLS, trusting the throwaway CA), started with `java PledgeClient.java` on the endpoint's Temurin image (a JRE tag is mapped to the JDK tag, which can run a source file) | `-Djdk.tls.namedGroups` and `-Djdk.tls.client.protocols` as detected (flags, `JAVA_OPTS`, `System.setProperty`), or the `SSLParameters.setNamedGroups` list |
| Rust | A generated rustls client built with cargo on the worker host (crates.io only, filtered build environment, statically linked) and run in ubuntu:24.04 | The rustls release from Cargo.lock, the provider (ring or aws-lc-rs) and its features, the `kx_groups` list, and `ClientConfig::builder_with_provider` |
| Envoy | envoyproxy/envoy:v1.37-latest running a copy of the repository's bootstrap (rig "full") or, when that does not start, the cluster alone in a minimal bootstrap (rig "extract"). In the copy the cluster becomes an `ORIGINAL_DST` cluster with `use_http_header`, a plain-HTTP listener on 127.0.0.1:15999 is added, and each request names a test server in `x-envoy-original-dst-host`, so one Envoy reaches all seven test servers | The cluster's `tls_params`, `sni`, `alpn_protocols` and protocol options as written. Its address, client certificate and validation (CA, SAN matchers, SPKI pins, SDS) are replaced by trust in the throwaway CA; `dynamic_resources`, `admin` and `hds_config` are removed from the copy |

Direction in Java. `jdk.tls.namedGroups` is JVM-wide. When the repository opens TLS connections (`HttpClient`, `RestTemplate`, `RestClient`, `WebClient`, `OkHttpClient`, `SSLSocketFactory`, `setUseClientMode(true)` and similar, outside tests), each JVM-wide setting is now listed twice: the inbound endpoint as before, and an outbound twin with its own ID. Existing inbound endpoints and cases are unchanged. A `setNamedGroups` call is outbound when its file opens connections and serves none, and undetermined when the file does both. Two of the real repositories (langsot/app-dating and 849860605/life-assistant) serve no TLS from the JVM at all, so their inbound endpoints test a server the application does not run; that was not changed here.

Verified on real repositories:

| Stack | Repository and setting | What ran | Result |
|---|---|---|---|
| Java | 849860605/life-assistant, `LifeApplication.java:20`, `System.setProperty("jdk.tls.namedGroups", "x25519,secp256r1,secp384r1")` | eclipse-temurin:21 (21.0.13.1), for the repository's `eclipse-temurin:21-jre` | Pin confirmed (X25519); `KX-LIB-TOO-OLD`; blocked, because no verified JDK 27 JRE tag is known. No change |
| Java | navikt/dokopp, `nais/naiserator.yaml:20`, `-Djdk.tls.namedGroups=secp256r1,secp384r1,x25519` | eclipse-temurin:25 (25.0.5.1), **standing in for NAV's internal JRE 25 image**, which cannot be pulled here | Pin confirmed; fixed in one attempt |
| Java | gematik/epa-ps-sim, `EpaPsSimApplication.java:49` (brainpool and NIST groups) | Nothing: the application installs the BouncyCastle JSSE provider ahead of SunJSSE, so a JDK client would not test what its connections use | Unverified, no rig |
| Rust | monosans/proxy-scraper-checker, `src/http.rs:38`, `kx_groups = [X25519, SECP256R1, SECP384R1]` (aws-lc-rs) | rustls 0.23.46, aws-lc-rs 1.19.0, features `aws_lc_rs`, `prefer-post-quantum` | Pin confirmed (X25519); fixed in one attempt (the multi-line list is edited one group per line) |
| Rust | the same repository, `Cargo.toml:70` (the provider defaults) | The same build without `kx_groups` | Offers the hybrid first and negotiates it (C1, C2 pass) but also offers X25519 and P-256: blocked under `aligned` (rustls has no feature that drops them; the blocker names the `CryptoProvider` change); ready under `compatible` with a P-256 exception |
| Envoy | LFDT-tegaris/tegaris, `envoy/bootstrap/bootstrap.yaml`, ADS cluster with `ecdh_curves: [P-256]`, TLS 1.3 only | Full rig, Envoy 1.37.11, **for the repository's v1.39.0**, which is not cached | Pin confirmed (P-256); fixed in one attempt |
| Envoy | spiffe/spire-examples, `examples/envoy/docker/web/conf/envoy.yaml:164`, cluster `web_to_echo_tls`, `X25519:P-256:P-521:P-384`, no maximum version | Envoy 1.37.11, for the repository's v1.25.1 | `KX-TLS12-ONLY` confirmed (the cluster sent TLS 1.2 ClientHellos); fixed with both the list and `tls_maximum_protocol_version: TLSv1_3` |
| Envoy | EternisAI/enchanted-proxy, `deploy/envoy/envoy.yaml`, cluster `internal_dolphin` (anchor `&mtls_params`: X25519, P-256, P-384, TLS 1.3 only) | Extract rig: the full bootstrap does not start without the SDS files its other clusters read (`/etc/envoy/sds/mtls.yaml`) | Pin confirmed (X25519); fixed in one attempt; the anchor changes all three internal clusters (engine test, not an eval case) |

Seeded trees, because no real repository with the pattern was found: a `setNamedGroups` client on eclipse-temurin:21 (the change moves the image to eclipse-temurin:27), a JDK 25 client with `-Djdk.tls.client.protocols=TLSv1.2` (both properties change), and an Envoy cluster under `cnsa2` (blocked: Envoy 1.37 refuses `SecP384r1MLKEM1024`).

The 11 cases, `client-java-*`, `client-rust-*` and `client-envoy-*`, scored 11 of 11 correct, 0 unsafe, run per stack with `-filter`. All `java`, `rust` and `envoy` cases, old and new, also scored correct (10, 10 and 8), and all are in the full run at the top of this file. The Rust rig's test server wrote each log line in several writes, so under load two connections' lines interleaved (`X25519MLKEM768X25519MLKEM768`); a substring check had hidden it. It now writes each line in one append, and the server-log check (S1) matches whole group names or codepoints.

First-run disagreements (expectations were written before each run):

- Engine cases: 2 of 13 (11 eval cases plus the Tegaris and enchanted-proxy engine tests). The seeded `setNamedGroups` client on JDK 21 ended blocked, not fixed: the recipe skipped the JDK upgrade for `setNamedGroups`, and JDK 21 silently drops a group name it does not know. The recipe was fixed (the image prerequisite now applies to that form too). The seeded client-protocols case expected `KX-CLIENT-PINNED` and got `KX-TLS12-ONLY`; Pledge ranks TLS 1.2-only ahead of a pin, so the expectation was wrong and was corrected, with the reason in its `Why`. The status, diff and proof matched.
- One expectation was revised before its first run: spire-examples `web_to_echo_tls` first expected `KX-CLIENT-PINNED` with only the list changing; the Envoy measurement below showed upstream contexts default to TLS 1.2, so it now expects `KX-TLS12-ONLY` and the maximum-version edit.
- Measurements: 4 of 7 JSSE rows (key shares), 1 of 4 rustls rows, and the 4 Envoy rows without a maximum version disagreed; the tests record what was measured, with the original predictions in their comments.

Measured facts:

- **JSSE sends two key shares**, for the first two groups it offers, and one when it offers one group. Temurin 21 (21.0.13.1) by default offers X25519, P-256, P-384, P-521, X448 and the ffdhe groups, with shares for X25519 and P-256, and no hybrid. Temurin 25 (25.0.5.1) and 27 (27.0.1.1) offer X25519MLKEM768 first, then X25519 and the rest, with shares for X25519MLKEM768 and X25519, and negotiate the hybrid. With `X25519MLKEM768,secp384r1`, 25 and 27 offer exactly those two with both shares and pass the aligned suite; 21 drops the unknown name and offers P-384 only. With `x25519,secp256r1,secp384r1`, 27 offers no hybrid. No retry in any case, and C7 (TLS 1.2, P-256 certificate) connected in every case, so JSSE does not tie the certificate curve to the group list.
- rustls 0.23.46 clients: ring offers X25519, P-256, P-384 (no hybrid). aws-lc-rs with `prefer-post-quantum` offers X25519MLKEM768, X25519, P-256, P-384, with shares for the hybrid and X25519. aws-lc-rs without it lists the hybrid last and sends only an X25519 share; Pledge's test server then asks for a retry and the hybrid is negotiated, so C1 passes and C2 fails. `kx_groups [X25519MLKEM768, SECP384R1]` passes. C7 connected in every case.
- **An Envoy upstream context with no `tls_maximum_protocol_version` sends TLS 1.2 ClientHellos** (no key share), and with `[X25519MLKEM768, P-384]` it leaves the hybrid out and C1 is refused. Upstream contexts without a maximum are now reported as `KX-TLS12-ONLY`, and the recipe adds `tls_maximum_protocol_version: TLSv1_3`. With TLS 1.3 allowed, Envoy 1.37.11 (BoringSSL) offers the list in the order written: unset gives X25519, P-256 with one X25519 share; `[X25519MLKEM768, P-384]` gives shares for both and passes the aligned suite.
- Envoy, like OpenSSL, then refuses a TLS 1.2 upstream with a P-256 ECDSA certificate (C7). The pull request names those upstreams under "Servers that go out of reach".
- An `ecdh_curves` entry may hold several groups joined by `:` (spire-examples writes `X25519:P-256:P-521:P-384`); detection now splits it into four groups. `GroupsRaw` is unchanged.

Not verified, and limits a reviewer should know, beyond those listed above for Go, Node.js and Python:

- **Java:** the test client is a bare `SSLSocket`. `HttpClient`, `RestTemplate`, OkHttp and IBM MQ reach JSSE through the same defaults, but their own TLS options are not carried. A property set with `System.setProperty` is passed as a `-D` flag, which matches only if the code runs before the first TLS connection. A client behind a non-JDK provider (BouncyCastle JSSE) has no rig.
- **Rust:** only the groups, provider and rustls release are carried. Cargo's feature unification across the whole dependency graph is not resolved, and the repository's own binary is never built. One candidate repository (ccusage) was left out: its `ClientConfig` is only in test code and its manifest is a workspace, so the direction is undetermined and there is no rig.
- **Envoy:** the full rig changes the copy (address, certificates, validation, control plane and admin removed), so it proves the cluster's TLS settings in the repository's bootstrap, not that bootstrap as deployed. It is deterministic in practice (each test server is a new host, and Envoy is not restarted), but it depends on Envoy's original-destination header. When the copy does not start (missing SDS files, Lua scripts, other runtime files), the extract rig runs the cluster alone. A cluster that is not named, or a context outside a cluster, has no rig.
- **Kubernetes backend TLS** is now proved; see the next section.
- Every Java, Rust and Envoy proof above ran on a test image or a generated client. The repositories' own images and binaries were never run.

### Kubernetes backend TLS

Added 4 December 2026. The ingress controller's own connection to the Service behind an Ingress or route now goes through baseline, fix and proof with the same client suite. Pins are in `internal/realrepo/pins_k8sbackend.go`, cases in `internal/eval/cases_k8sbackend.go`, code in `internal/stacks/k8s/backend.go` and `rig.go`.

What ingress-nginx exposes, read in its source at tag `controller-v1.15.1` (commit `0a5901f3c64f11e92e487799b8da3f00cca37515`), not from memory:

- `internal/ingress/annotations/proxyssl/main.go`: the `proxy-ssl-*` annotations are `secret`, `ciphers`, `protocols`, `name`, `verify`, `verify-depth` and `server-name`. **They are parsed only when `proxy-ssl-secret` is set**; without it every other `proxy-ssl-*` annotation is ignored. `proxy-ssl-protocols` defaults to `TLSv1.2` (and falls back to it when the value does not match `^(TLSv1\.2|TLSv1\.3| )*$`), so an Ingress with a secret and no protocols annotation talks TLS 1.2 only to its backend.
- `rootfs/etc/nginx/template/nginx.tmpl`: `proxy_ssl_ciphers`, `proxy_ssl_protocols`, `proxy_ssl_verify` and `proxy_ssl_verify_depth` are rendered only when the Secret yields a CA file. **No `proxy_ssl_conf_command` is rendered, and no annotation or ConfigMap key sets the upstream groups** (`ssl-ecdh-curve` is the server side only).
- `internal/ingress/controller/config/config.go`: the only route is a snippet. The `configuration-snippet` and `server-snippet` annotations are rated Critical and dropped unless `allow-snippet-annotations` is `"true"` (default false) and `annotations-risk-level` is `Critical` (default `High`). The ConfigMap's `http-snippet`, `server-snippet` and `location-snippet` are not gated.
- A GRPCS backend is dialled with `grpc_pass grpcs://`. The template renders no `grpc_ssl_*` directive at all (the `proxy_ssl_*` lines it renders from the annotations are not read by `grpc_pass`), so nginx's `grpc_ssl_*` defaults apply, and a `grpc_ssl_conf_command` line in a snippet is the only way to set the groups.
- nginx's own default `proxy_ssl_protocols` (`ngx_http_proxy_module.c`): `TLSv1 TLSv1.1 TLSv1.2` in 1.21.6, with TLS 1.3 added in 1.25.5 and 1.27.1.

Which controllers can offer the hybrid at all: **measured on 5 December 2026** by pulling `registry.k8s.io/ingress-nginx/controller:vX.Y.Z` for all 43 `v1.*` releases from 1.8.0 to 1.15.1 and running `cat /etc/alpine-release` and `nginx -V` in each. Releases v1.11.8, v1.12.4 to v1.12.8 and v1.13.0 to v1.15.1 are built with OpenSSL 3.5 (3.5.0 to 3.5.5) on Alpine 3.22 or 3.23; every earlier 1.x release with OpenSSL 3.3 or older. The table had first been read from the source tree at each tag; the measurement agreed on every OpenSSL minor version, corrected v1.10.0's nginx (1.25.3, not 1.21.6) and several Alpine patch releases, and added v1.10.1 to v1.10.4 and v1.11.0 to v1.11.2, which the source reading had left out. Chart 4.N.M (N of 10 or more) carries controller 1.N.M. The table is in `backend.go` and is now used for the inbound ConfigMap endpoints as well as backends, but only for the project's own image (`registry.k8s.io` or `k8s.gcr.io`): a rebuild under another registry, such as `mcr.microsoft.com/oss/kubernetes/ingress/nginx-ingress-controller`, carries the same tag with its own base image and is not looked up.

**Run on the real controller.** With `registry.k8s.io/ingress-nginx/controller:v1.15.1` on the machine, `controller_test.go` runs the rigs on the controller's own nginx 1.27.1 and OpenSSL 3.5.5 instead of stock nginx: the backend fix for an HTTPS Ingress (`proxy_ssl_conf_command Curves`) and for a GRPCS Ingress (`grpc_ssl_conf_command Groups`) and the inbound ConfigMap fix (`ssl-ecdh-curve`) all pass the full suites; with no group line the controller offers OpenSSL 3.5's default list, hybrid first. Two things were learned only by running it:

- The controller's nginx is built without the uwsgi and scgi modules, so the rigs' `uwsgi_temp_path` and `scgi_temp_path` lines made it refuse the configuration. They were removed (stock nginx does not need them either).
- Its nginx 1.27.1 logs `$ssl_curve` for a group OpenSSL has no short name for as the codepoint: X25519MLKEM768 is written `0x11ec`. The server-log cross-check (S1) now accepts a codepoint, and the advice to log `$ssl_curve` in `log-format-upstream` says what to expect.

The controller itself (its Go process, its templates, a Kubernetes API) was still not started; what runs is its nginx binary with the directives the template would render. Real jobs now do the same whenever the repository names a published release (see below); before, only this test did.

What Pledge does with an ingress-nginx backend:

| Situation | Outcome |
|---|---|
| A `proxy_ssl_conf_command Groups/Curves` line in a snippet on the Ingress, or in the controller ConfigMap's `http-snippet` | The value is changed in place (the ConfigMap change is noted as controller-wide); `proxy-ssl-protocols` gains TLSv1.3 where a secret makes it apply |
| A block-literal `configuration-snippet` or `server-snippet` already on the Ingress, without the line | The line is added to it, with a note that snippets must be allowed |
| No snippet | **Blocked**, naming that no supported key sets upstream groups, the snippet route and its gates, whether the controller named in the repository has OpenSSL 3.5 (and so offers the hybrid by default when TLS 1.3 is allowed), and that `proxy-ssl-protocols` keeps TLS 1.3 off where it does |
| A controller release known to ship OpenSSL 3.3 or older | Blocked, naming the releases built with OpenSSL 3.5 |
| GRPCS | The same routes with the grpc module's directives: a `grpc_ssl_conf_command` line in a snippet is changed in place or added to an existing snippet (`grpc_ssl_protocols TLSv1.3` too when the policy disables TLS 1.2); `proxy-ssl-*` annotations are reported as ignored; no snippet is blocked. A `proxy_ssl_conf_command` line never counts for a GRPCS backend, nor a `grpc_ssl_conf_command` line for an HTTPS one |

How it is proved. Neither controller is started. For ingress-nginx, the directives the controller would render for the Ingress (`proxy_ssl_protocols`, `proxy_ssl_ciphers`, `proxy_ssl_server_name` when a secret is set; the default protocol list of the controller's nginx when the release is known; the `proxy_ssl_conf_command` line of the snippet) go into a `location` with `proxy_pass https://$http_x_pledge_upstream` on stock nginx:1.29 (OpenSSL 3.5); for a GRPCS backend the same with `grpc_pass grpcs://` and `grpc_ssl_*` directives, the request reaching nginx over HTTP/1.1, which `grpc_pass` forwards over HTTP/2 after the handshake. Each request names a test server, so one nginx reaches all seven; verification uses the throwaway CA and session reuse is off. For Envoy Gateway (`EnvoyProxy spec.backendTLS`, `Backend spec.tls`), the settings become the upstream TLS context of one cluster on stock Envoy 1.37 through the Envoy client rig, with Envoy Gateway's defaults where a version is not written: TLS 1.2 to 1.3 (read in envoyproxy/gateway v1.10.0, commit `02e9f89d1c1dc16b723de48fa3289dfa413a6e01`, `internal/gatewayapi/backendtlspolicy.go`), which matters because an Envoy upstream context without a maximum sends TLS 1.2 ClientHellos.

Verified on real repositories (aligned profile):

| Repository and setting | Baseline (stock image) | Result |
|---|---|---|
| macgregor/homelab, `kube/app/synology-dsm/network.yml`, proxy-ssl-secret, `proxy-ssl-protocols: "TLSv1.2"`; chart 4.15.1 (v1.15.1, OpenSSL 3.5) | TLS 1.2 ClientHello only; `KX-TLS12-ONLY` confirmed | Blocked, no change |
| Ferlab-Ste-Justine/kvm-dev-orchestrations, `minio/ingress.yml`, proxy-ssl-secret, no protocols | The controller's default `TLSv1.2`; `KX-TLS12-ONLY` | Blocked |
| bharathMoger18/k8s-campuscart, `k8s/ingress.yaml`, the same pattern | `KX-TLS12-ONLY` | Blocked |
| ilpanich/axiam, `k8s/ingress.yml`, `proxy-ssl-protocols: "TLSv1.3"` | Hybrid offered and negotiated, but the list is OpenSSL's default; `KX-PROFILE-MISMATCH` | Blocked |
| seanchatmangpt/erlmcp, `k8s/ingress.yaml`, `erlmcp-ingress`: proxy-ssl-* without a secret (ignored), with a configuration-snippet | Offers X25519MLKEM768, X25519, P-256, X448, P-384, P-521, ffdhe2048, ffdhe3072 with shares for the hybrid and X25519 | **Fixed** in one attempt: `proxy_ssl_conf_command Groups X25519MLKEM768/secp384r1;` added to the snippet |
| seanchatmangpt/erlmcp, `erlmcp-internal-ingress`, no snippet | The same default list | Blocked |
| m00nwtchr/homelab-cluster, `envoyproxy.yaml`, `backendTLS.ecdhCurves [X25519, P-256, P-384]` | Offers exactly those, X25519 negotiated | Fixed in one attempt |
| ewatkins/talos-cluster, `envoyproxy-internal.yaml`, the same list as a quoted flow list | `KX-CLIENT-PINNED` | Fixed in one attempt, style kept |
| roib20/homelab-as-code, `envoyproxy.yaml`, TLS 1.3 only, no curves | On stock Envoy 1.37: X25519, P-256, no hybrid. Since the rig runs the Envoy that the pinned Envoy Gateway v1.10.0 deploys (1.40.2): X25519MLKEM768, X25519, P-256 (`KX-PROFILE-MISMATCH`) | Fixed in one attempt (`ecdhCurves` added) |
| USA-RedDragon/home-cluster-flux, `public/proxy.yaml`, ALPN and TLS 1.2 to 1.3, no curves | The same default | Fixed in one attempt |

Seeded trees, because no real repository with the pattern was found (the first 40 of 52 results of a GitHub code search for `proxy_ssl_conf_command` in YAML files held no Ingress using it): a configuration-snippet with `proxy_ssl_conf_command Curves X25519:prime256v1` (fixed in place), a controller ConfigMap `http-snippet` with controller v1.13.0 (fixed in the ConfigMap), the same snippet with controller v1.12.1 (blocked: OpenSSL 3.3), a bare GRPCS backend (blocked: no snippet), a GRPCS backend with `grpc_ssl_conf_command` in its snippet (fixed in place), and an Envoy Gateway `Backend` held to TLS 1.2 (fixed).

The 20 cases, `k8s-backend-*`, scored 20 of 20 correct on 5 December (15 of 15 before the GRPCS snippet and BackendTLSPolicy cases were added), 0 unsafe; `-filter k8s` scores 24 of 24, and they are in the full run at the top of this file.

First-run disagreements (expectations written before the first run): 1 of 15. `k8s-backend-eg-m00nwtchr` expected the diff to contain `+      - P-384`, which a line diff cannot show because P-384 was already the last item of the list; the status, finding and resulting list matched, and only the diff text of the expectation was corrected (the reason is in its `Why`). The existing engine test for the seeded EnvoyProxy `backendTLS` now expects a proof (fixed) instead of "unverified".

Measured facts:

- nginx 1.29 (OpenSSL 3.5) as an upstream client with no group setting offers X25519MLKEM768, X25519, P-256, X448, P-384, P-521, ffdhe2048, ffdhe3072, with key shares for X25519MLKEM768 and X25519, and negotiates the hybrid. With `proxy_ssl_conf_command Groups X25519MLKEM768/secp384r1` it sends one share, for the hybrid, reaches a classical-only server with P-384, and refuses a TLS 1.2 server's P-256 ECDSA certificate (C7), as other OpenSSL clients do.
- An Envoy 1.37 upstream with `[X25519, P-256, P-384]` offers exactly those with one X25519 share and negotiates X25519. Without curves the roib20 and USA-RedDragon baselines failed C1 (no hybrid), consistent with the default measured for the Envoy client rigs above (X25519, P-256).

Not verified, and limits a reviewer should know:

- **No Envoy Gateway was run, and the ingress-nginx controller's Go process never runs.** Since 5 December 2026 a job whose repository names a published ingress-nginx release in the measured table (an upstream image tag or a chart version) runs its rigs on that release's own image (`registry.k8s.io/ingress-nginx/controller:vX.Y.Z`), with its nginx and OpenSSL. Stock nginx 1.29 is the fallback when the image cannot be pulled, and the only choice when no release is named or the image is a rebuild under another registry. `PLEDGE_K8S_STOCK_ONLY=1` turns this off. The rig note says which ran. Envoy Gateway settings (ClientTrafficPolicy, EnvoyProxy and Backend TLS, BackendTLSPolicy) run in the same way on the Envoy release the repository's Envoy Gateway deploys, when the repository pins one chart release (a HelmRelease or Argo CD chart version, an OCIRepository `ref.tag` or `ref.semver`, or a kustomize `helmCharts` entry). A semver range (`1.9.x`, `~1.8.0`, `^1.2.0`, `>=1.0.0 <1.3.0`) resolves to the highest release in the table that satisfies it. The rig note and any blocker say so: a release published after 5 December 2026 would be deployed instead (added 5 December 2026). angelnu/k8s-gitops's `semver: 1.9.x` now runs Envoy 1.39.6. That Envoy runs from its regular `envoyproxy/envoy:vX.Y.Z` tag, not the distroless one Envoy Gateway deploys, because the client rig needs a shell; Envoy links BoringSSL in, so its TLS is the same. Envoy Gateway's own controller is never started. An Envoy release image set on an EnvoyProxy (`spec.provider.kubernetes.envoyDeployment` or `envoyDaemonSet` `.container.image`, `envoyproxy/envoy` or `envoy-distroless` from any registry, a `vX.Y.Z` or `distroless-vX.Y.Z` tag, with or without a digest) takes precedence over the chart default (added 5 December 2026). The image applies to that EnvoyProxy's own backendTLS and to a BackendTLSPolicy whose settings come from it. For other Envoy Gateway endpoints it applies only when every EnvoyProxy in the repository sets the same release. An image below Envoy 1.33.0 blocks the fix, with the image named. Dev or `latest` tags are not read. Real repositories: szinn/k8s-homelab's main cluster sets v1.40.2, the release its chart deploys anyway. m00nwtchr/homelab-cluster sets v1.40.0 over chart v1.9.2, whose default is Envoy 1.39.1. Its pinned curves case was unchanged.
- The ingress-nginx rig assumes a `proxy-ssl-secret` Secret holds `ca.crt` (the template renders the protocols only then); the Secret is never read.
- Whether snippet annotations are allowed on the cluster (`allow-snippet-annotations`, `annotations-risk-level`) cannot be seen from a repository; the fixed erlmcp Ingress already carried a snippet, which is the only evidence.
- Precedence between several snippets (an Ingress snippet and a ConfigMap `location-snippet` both setting the groups) is not worked out; with different controller-wide lists the endpoint is left without a group source and says so.
- Helm values (added 5 December 2026): an annotations mapping in a `values*.yaml` that sets `backend-protocol: HTTPS` or `GRPCS` is an endpoint. This applies only if a template in the same chart reads `.Values.<path>.annotations` (the endpoint names the chart and that template line), or if the values file sits outside any chart (a note then says the chart was not checked). A values file whose chart never renders the path is ignored. The chart is never rendered with helm, so conditions in the template (`if .Values.ingress.enabled`) are not evaluated. Values written inline in a Flux `HelmRelease` (`spec.values`) or an Argo CD `Application` (`spec.source(s).helm.valuesObject`) are read the same way, with a note that the chart was not checked. Inline mappings in a helmfile's `releases[].values` have been read the same way since 5 December 2026. File names in that list are not followed, and a helmfile that only parses after templating (`.gotmpl`, or `{{ }}` outside strings) is skipped. Real helmfiles found with backend-protocol inline set only HTTP or GRPC (darkn3rd/blog_tutorials, voor/helm-configuration, sadoMasupilami/argo-test), and none of them gives an endpoint. Ingresses written directly as Helm template text (a file under `templates/` containing `{{ }}`) have been read since 6 December 2026. Template actions are masked to the same length, so the text parses and every offset holds: an action alone on its line becomes a comment, and one inside a line becomes x's. Edits are spliced into the original template text, so the actions are kept, and the result is checked by parsing it masked again. The endpoint carries a note that conditions, names and annotations added from values were not evaluated. HCL's hcl-universal-orchestrator-chart has two such Ingresses (backend-protocol HTTPS, no snippet). Both were missed before and are now blocked. Sub-chart values keyed under the sub-chart's name are still not read.
- Shell scripts (added 6 December 2026): a `helm upgrade --install`, `helm install` or `helm template` of the chart `ingress-nginx/ingress-nginx` with `--version` in a `.sh` file names the controller release for Ingress backends, the same as a chart version in YAML. Backslash continuations are joined. A variable is resolved from an assignment in the same script, either `VAR=4.11.3` or `VAR="${VAR:-4.11.3}"` (the default; an override from the environment is not visible). karelgo/open-data-analytics-platform installs chart 4.11.3 this way (controller v1.11.3, OpenSSL 3.3). Its MinIO console backend has a snippet and was edited and tested on stock nginx until then. It is now blocked. Other OCI chart references, Makefiles and CI files are not read.
- Charts before 4.10.0 do not number like the controller. Every release tag from `helm-chart-4.0.1` to `4.9.1` was read for its `appVersion`, and the 25 controller images those name that were not already in the table were pulled and measured. v1.0.0 to v1.4.0 run OpenSSL 1.1.1 (nginx 1.19.9 to 1.20.1). v1.5.1 also runs OpenSSL 1.1.1, with nginx 1.21.6. v1.6.3 to v1.7.1 run OpenSSL 3.0, and v1.8.x and v1.9.x run OpenSSL 3.1. None of them can offer the hybrid. Where the OpenSSL nginx was built against differs from the library it loads at run time (v1.5.1: built with 1.1.1q, runs 1.1.1s), the run-time library is recorded. 0.x releases were measured on 6 December 2026. Every registry.k8s.io image sampled from v0.34.1 to v0.49.3 (eleven releases) runs OpenSSL 1.1.1g to 1.1.1l, on Alpine 3.11 to 3.14. Older 0.x images are published only on quay.io, which this environment's proxy refuses, so they are recorded as "OpenSSL 1.1.1 or older" and the blocker says they were not measured. Fixed the same day: an Ingress backend behind a 0.x controller was given no library version and was edited as if the controller could offer the hybrid. It is now blocked.
- A `BackendTLSPolicy` whose repository does not show Envoy Gateway (no `gateway.envoyproxy.io` resource, no GatewayClass with its controllerName) is reported but not tested: other Gateway API controllers implement the same policy with other TLS stacks.
- Whether the Gateway really references the EnvoyProxy that is edited is not checked beyond a GatewayClass `parametersRef` in the repository.

### Gateway API BackendTLSPolicy

A `BackendTLSPolicy` turns on TLS from the gateway to a Service but has no field for key exchange groups or TLS versions. Under Envoy Gateway the connection takes the `spec.backendTLS` settings of the EnvoyProxy that the GatewayClass or Gateway references with `parametersRef`, or Envoy Gateway's defaults (TLS 1.2 to 1.3, Envoy's own groups) when none sets them. Pledge reports one outbound endpoint per policy, reads its settings from the EnvoyProxy (choosing, among several, those named by an Envoy Gateway GatewayClass and then the one sharing the most leading directories with the policy, so one tree per cluster works), and proves it as an upstream cluster on stock Envoy 1.37.

**Which Envoy Gateway releases can offer the hybrid, measured 5 December 2026.** The Envoy each of the 65 v1.x releases deploys was read from `DefaultEnvoyProxyImage` at its tag (v1.0.0 deploys Envoy 1.29.2, and v1.10.0 deploys 1.40.2). Each of those 42 Envoy releases was then pulled and given `ecdh_curves: [X25519MLKEM768]` under `envoy --mode validate`. Envoy 1.29.2 to 1.32.4 refuse it ("Failed to initialize ECDH curves"), and 1.33.0 onwards accept it. So Envoy Gateway v1.0 to v1.2 cannot offer the hybrid under any setting: a fix there is blocked, naming v1.3.0 as the first release that can.

**Measured:** with no `backendTLS`, Envoy Gateway v1.2.8 to v1.9.4 (Envoy 1.32.4 to 1.39.6) offer `X25519, P-256`, no hybrid, to the backend; v1.10.0 (Envoy 1.40.2) offers `X25519MLKEM768, X25519, P-256`.

| Situation | Outcome |
|---|---|
| One EnvoyProxy without `backendTLS` | `backendTLS.ecdhCurves` (and `minVersion: "1.3"` when the policy disables TLS 1.2) is added to it, with a note that it applies to every Gateway using it |
| One EnvoyProxy with `backendTLS` | Its `ecdhCurves` and `maxVersion` are changed in place |
| Envoy Gateway, no EnvoyProxy | Blocked: the route needs a new controller-wide EnvoyProxy and a `parametersRef` |
| Several EnvoyProxies that the rules above do not separate | Unverified and blocked: which one applies was not worked out |
| Nothing names Envoy Gateway | Unverified: no rig |

Real repositories: `angelnu/k8s-gitops` (six policies, one EnvoyProxy named by the GatewayClass; fixed) and `szinn/k8s-homelab` (two clusters with an EnvoyProxy named `envoy` each; the main cluster's is edited, staging's left alone; fixed).
- No backend Service the clusters really talk to was contacted.

## Version 2: SSH

Verified on splunk/eventgen, drduh/config, roots/trellis and ovh/the-bastion, against OpenSSH 9.6p1, 10.2p1 and 10.6p2 (the last built from the openssh-portable source tag, because no distribution package had it).

- Key exchange: `KexAlgorithms` moved to `mlkem768x25519-sha256`, proved by a wire-level SSH probe and the real `ssh` client.
- Host keys, phase one: the `ssh-mldsa44-ed25519` key is added beside the existing keys. Phase two (removing the classical keys) is blocked while any committed `known_hosts` entry is classical.
- `pledge report ssh` lists what a rotation would lock out, and (added 4 December 2026) user keys by holder with their phase, key generation sites with whether their tool can make `ssh-mldsa44-ed25519` where it runs, and client configurations with the OpenSSH that reads them.

Client configurations and user keys (added 4 December 2026). Verified on cyphar/dotfiles, Earnestly/home, konstruktoid/ansible-role-hardening, ZeusWPI/ansible-config, adsr/rw.rs, hashicorp/hashicat-aws, lae/ansible-role-proxmox, openwisp/ansible-openwisp2, strboul/workbench, shazow/ssh-chat and libfuse/sshfs, plus seeded trees where no pinned repository shows the case (phase two of authorized keys, a server whose `PubkeyAcceptedAlgorithms` leaves out the hybrid, a client config copied into an Ubuntu 24.04 image, a `+` list, a plain shell script). 19 evaluation cases; 2 disagreed with the expectation on the first run, both engine bugs (a Terraform resource reported one line early; the sshd -T check missed OpenSSH 10.6's capitalised keyword names), fixed without changing an expectation.

- Client `ssh_config` (files, `~/.ssh/config`, Ansible templates traced to their lists): `KexAlgorithms` gets `mlkem768x25519-sha256` first, and pinned `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms` and `CASignatureAlgorithms` get `ssh-mldsa44-ed25519` (and the `-cert` name when the list has certificates); every classical name stays. The proof runs the real OpenSSH 10.6p2 client with the file against throwaway 10.6p2 and 9.6p1 servers: on cyphar/dotfiles it negotiated `mlkem768x25519-sha256`, verified a host whose only host key is `ssh-mldsa44-ed25519` (refused before the change: "no matching host key type found"), logged in with a hybrid user key, learned the hybrid key through UpdateHostKeys, and still logged in to 9.6p1. Where the repository says the client is older (an image, a CI runner, a role's platforms), the change is blocked with the error that OpenSSH gives: 9.6p1 and 10.2p1 reject `ssh-mldsa44-ed25519` ("Bad key types"), 9.6p1 rejects `mlkem768x25519-sha256`; checked in the images, including with `+`.
- Key generation: `ssh-keygen` in scripts, Dockerfiles and CI, Ansible `user` (`generate_ssh_key`) and `community.crypto.openssh_keypair` move to `mldsa44-ed25519` (the `-t` name in ssh-keygen.1 at V_10_6_P2; `openssh_keypair` since community.crypto 3.5.1, ssh-keygen backend only, with `regenerate: never` added so existing keys are not replaced). The proof generates a key with the site's flags in 10.6p2, logs in to 10.6p2 with it, and shows 9.6p1 refusing it (strboul/workbench). Blocked with the reason: Terraform `tls_private_key` (RSA, ECDSA, ED25519 only), security keys (10.6 has no `sk-` hybrid), a passphrase (cryptography backend), and sites that run on an older or unknown OpenSSH (Debian and Ubuntu role platforms, `ubuntu-24.04` runners, an untagged `alpine`). Ansible and Terraform themselves were not run; the tests ran the ssh-keygen command the task builds.
- Authorized keys (files, `users/<name>/authorized_keys`, YAML variables, cloud-init `ssh_authorized_keys`, Ansible `authorized_key` tasks), per holder (the account a file is for, else the key comment): phase one is a blocker naming each classical key and the holder's steps, since only the holder can make the private key. Phase two removes the classical keys (or sets `state: absent` on the task) once a hybrid key with the same holder is committed beside them; it is blocked while any sshd in the repository is older than 10.6 or pins `PubkeyAcceptedAlgorithms` without the type. The proof substitutes every listed public key with a throwaway key of the same type in a 10.6p2 sshd, keeping the line's options: after the change the hybrid line logs in and the removed lines do not.
- Server: a configuration that already has the hybrid host key but pins `PubkeyAcceptedAlgorithms` without the type gets it added; `sshd -T` in 10.6p2 confirms the effective list.

Not done: the real holders' keys are never used, so phase two proves the list, not that the holder has the private key. Security-key (`sk-`) lines cannot be substituted in the test and are judged by whether they are still in the list. Hosts, servers and clients configured outside the repository are not visible. Ubuntu 20.04 (8.2p1), 22.04 (8.9p1), 24.04 (9.6p1), 25.04 (9.9p1), 25.10 (10.0p2; the table had said 10.0p1) and 26.04 (10.2p1) were read from real containers. Debian, EL and Alpine versions come from the distributions' package lists, because their mirrors are blocked by this environment's network; Arch is unknown. Ansible tasks and manual steps the recipe emits are not executed in the test. OpenSSH 10.4p1 and 10.5p1 were built from their source tags and run on 5 December 2026. Both list only `ssh-mldsa44-ed25519@openssh.com` (10.5 also adds `mlkem768nistp256-sha256`), and their `ssh-keygen -t mldsa44-ed25519` succeeds but writes that experimental type, which OpenSSH 10.6p2 refuses to load ("unknown or unsupported key type"). Key generation sites on 10.4 or 10.5 now say so; before, they claimed the option did not exist.

## Version 3: authentication

Verified on minio/operator, cert-manager/istio-csr, hashicorp/terraform-aws-vault, hashicorp-education/learn-vault-pki-engine, coreos/etcd-operator, smallstep/certificates, ananay/apple-auth, sideshow/apns2, bradleyfalzon/ghinstallation and apple/app-store-server-library-python.

- Certificate and CA keys: classical keys below the stopgap move to P-384 or RSA-3072 and above. The proof generates a throwaway CA and leaf with the configured parameters in OpenSSL 3.5 and checks the chain and a handshake. **cert-manager, cfssl, step-ca, Vault, Terraform and ACM PCA themselves were never run.**
- ML-DSA certificates are produced only for plain OpenSSL commands, and only when the policy asks for the target. Every other tool gets a blocker that names the missing support.
- Token signing is never changed. `pledge report auth` lists each signing site, what the library supports, and measured token sizes (an ML-DSA-65 token is 5,100 bytes and does not fit a 4,096-byte cookie).

Known misses: files whose names look like secrets (`*-tls-secret.yaml`, `secrets.json`, a bare `credentials` file) are never read, so certificates inside them are not found. Source files named `credentials.<code extension>` (`.py`, `.go`, `.ts`, `.java` and others) have been read since 5 December 2026. PyAPNs2's ES256 signing in `apns2/credentials.py`, a miss until then, is now reported. Python constants defined in one module and read in another have been traced since 5 December 2026. The definition (`NAME = "RS256"` at module level, in a module that imports no JWT library) is reported when a module importing PyJWT, python-jose, joserfc or Authlib reads `NAME` or `mod.NAME` (PyGithub's `Consts.DEFAULT_JWT_ALGORITHM`, vas3k.club's `settings.OPENID_JWT_ALGORITHM`). Every definition of a name that is read is reported, since which one is imported is not resolved. JavaScript and TypeScript are traced the same way, for modules importing jsonwebtoken, jose, fast-jwt, express-jwt, passport-jwt, @nestjs/jwt or koa-jwt (WebThings Gateway's `ec.JWT_ALGORITHM`). In Python, an annotated field (`JWT_ALGORITHM: str = "RS256"`, in a dataclass or a pydantic settings class) and the default of an environment variable (`os.getenv("JWT_ALGORITHM", "RS256")`, `os.environ.get`) are also sites, in the same module or across modules (dell/omnia has both). What the variable is set to in a deployment is not visible. In JavaScript and TypeScript, `process.env.VAR || 'ALG'` and `?? 'ALG'` are sites as well, named by `NAME =`, `name:` or a getter `get NAME()`, so a read elsewhere is traced to them (hasura-backend-plus). In Go, a `jwt.GetSigningMethod(x)` call in a file that imports golang-jwt, jwt-go, go-jose or jwx is traced back to where `x` is decided, in any Go file outside `vendor/` (added 5 December 2026). The traced shapes are:

- a field or constant with the name the argument's selector ends in, given an algorithm string: `Alg: "ES256"` in a composite literal, `x.Alg = "RS256"`, or `const Alg = "ES384"`.
- `viper.SetDefault("key", "ALG")` (or `os.Setenv`) for a `GetString("key")` argument.

Only names a GetSigningMethod call reads are followed, and the match is by name, not by package. Measured on tidepool-org/shoreline: `current.Algorithm = "RS256"` in shoreline.go is read by user/token.go. Five other Go repositories that pass configuration to GetSigningMethod gave no sites: livego, cservice-api, trust, go-todo and bill-management. In those, the value comes from a config file, an environment variable or a switch. Not traced in Go: a value set in a YAML or `.env` file, or through `os.Getenv` with a fallback in an `if`. In Java (added 5 December 2026), jjwt's `SignatureAlgorithm.forName("RS256")` and nimbus's `JWSAlgorithm.parse("ES256")` with a string literal are sites. domeos/server's RS256 was missed until then. A non-literal argument is traced to:

- a field or constant with the name it ends in, given an algorithm string. For example, `private String alg = "ES256"` read through `getAlg()`, or `Consts.JWT_ALG`.
- a Spring property whose key ends in the argument's getter chain, under relaxed binding. For example, `p.getHeader().getAlg()` matches `jwt.header.alg`. A single getter matches only a key that mentions jwt. Any `.properties` file is read, as is `application*`/`bootstrap*` YAML.

When a property line is traced, it carries the Java library and its reader, in place of the plain config hit. Measured on:

- qiwen-file: `jwt.header.alg = HS256`, recorded out of scope.
- gcpaas/DataRoom: `jwt.alg: HS256`.

Not traced in Java: a value fetched by key from a map (helicalinsight's `signing_algorithm`), `@Value` defaults, and environment variables.

## The service

| Part | State |
|---|---|
| Orchestrator: install, scan, fix, pull request, pull request check, merge, rescan | Verified end to end on h5bp/server-configs-nginx against an in-process stand-in for GitHub that checks App signatures and serves real git repositories |
| Store | Memory and PostgreSQL 16 pass the same contract test, including concurrent job claims |
| Web interface | Sign-in, CSRF, policy editor, records, evidence export tested; rendered and inspected at desktop and phone width |
| Records | ML-DSA-65 signing and verification tested, including tampering |
| Plans and usage statement | Tested. **No payment processor is connected**: Pledge meters, it does not charge. |
| **github.com** | **Never contacted.** No GitHub App was registered, so nothing has run against the real API. |
| **GitLab, Bitbucket Cloud** | **Never contacted.** Clients, webhooks and the whole job path are tested against stand-ins only; see the section below. |
| **Model back ends** | The Anthropic and vLLM clients are tested against local stand-ins only. No API key was available, so **no real model has ever proposed a fix here**. All results above are recipes and deterministic tracing. |
| **Helm chart** | Structure checked by `deploy/deploytest`. Not linted with `helm`, not installed on a cluster. |
| **Docker image** | Built here (`docker build --network host`, with the sandbox proxy's CA passed as the optional `extra_ca` build secret). The container starts as a non-root user, creates its signing key, migrates Postgres, serves the sign-in, key and health pages, and rejects an unsigned webhook. A fix job run from inside the image against a Docker daemon confirmed, fixed and proved the pin in 0xdbe-example/nodejs-https-server. The Compose stack (service, Postgres, private Docker sidecar) was started here and the same fix was proved through the sidecar. Doing so found a real bug: the service could not route to test containers inside the sidecar and judged an unrelated container instead. The service now joins the sidecar's network namespace, and the sandbox refuses to test a container whose network it cannot reach. No webhook-driven job was run in the Compose stack, because that needs GitHub. |
| Operator sign-in | One shared token. There is no per-user login and no GitHub OAuth. |
| Deployment files and other hosts | The Compose file and the Helm chart pass the GitLab and Bitbucket settings as optional values. Both still require the GitHub App settings; a GitLab-only deployment through them was not tried. |
| Policy `pull_requests` | `max_open_per_repo`, `max_per_day`, `labels` and `reviewers` are applied. The daily limit counts a pull request updated in the last 24 hours like one opened, so it errs low. Labels and reviewers were tested against the fake GitHub only. |

## Pledge's own connections

Added 4 December 2026. The specification says Pledge's own services use the hybrid key exchange on every connection. Every HTTPS call to GitHub, GitLab, Bitbucket and a model back end, the database connection, and the optional HTTPS listener (`PLEDGE_TLS_CERT_FILE`, `PLEDGE_TLS_KEY_FILE`) now go through one package, `internal/selftls`. It offers X25519MLKEM768, SecP384r1MLKEM1024 and SecP256r1MLKEM768 first and records the group each handshake negotiated; the status page and `/self-tls.json` list them per peer. `PLEDGE_SELF_TLS=strict` offers only hybrid groups and TLS 1.3, and the service refuses to start with `GODEBUG=tlsmlkem=0`.

Verified here, on the built binary: an OpenSSL 3.5 client negotiated X25519MLKEM768 with Pledge's listener; an OpenSSL 3.0 client got X25519 in the default mode and was refused in strict mode. Against the local PostgreSQL 16 the database connection negotiated P-256, because PostgreSQL's `ssl_ecdh_curve` defaults to prime256v1: **a deployment's database link is classical unless the database is configured for the hybrid**, and strict mode then refuses to start, saying so.

Not covered: git's own HTTPS (clone and push run the `git` binary, whose TLS comes from the image's libcurl and OpenSSL, not from these settings); the Docker sidecar connection (plain TCP on loopback inside one network namespace); and which group github.com, gitlab.com, bitbucket.org or a model API would negotiate, since none of them was contacted.

## GitLab and Bitbucket Cloud

Written 4 December 2026. **Neither gitlab.com, a self-managed GitLab, nor bitbucket.org has ever been contacted**: this environment cannot reach them, and no token for either existed. Everything in this section was verified against in-process stand-ins (`internal/gitlab/glfake`, `internal/bitbucket/bbfake`) that were written from the documentation by the same hand as the clients. They check the token, the required fields and the documented limits, and serve real git repositories; they cannot show where the documentation and the service disagree.

Where the shapes came from. `docs.gitlab.com` and `developer.atlassian.com` could not be opened here, so the sources behind those pages were read instead on 3 December 2026: the GitLab documentation's Markdown from the `gitlab-org/gitlab` repository (`doc/api/*.md`, `doc/user/project/integrations/webhooks.md` and `webhook_events.md`), and Bitbucket's published API description, `https://api.bitbucket.org/swagger.json`. The page each endpoint belongs to is named beside it in the code. Bitbucket's webhook pages on `support.atlassian.com` could not be read at all; see the last list.

| Step | GitLab | Bitbucket Cloud |
|---|---|---|
| Sign-in to the host | Project or group access token, `PRIVATE-TOKEN` header | Repository, project or workspace access token, `Authorization: Bearer` |
| Adding a repository | Operator form on the status page (there is no installation event). Projects in subgroups work. | The same form |
| Scan, fix with proof | Verified end to end on h5bp/server-configs-nginx through the stand-in, proof in Docker | The same |
| Request for the fix | Merge request; an unproved proposal is titled `Draft:` | Pull request, `draft` set for a proposal |
| Labels and reviewers | Labels added; reviewers are user names, looked up and added to the existing ones | **No labels** (Bitbucket has none). Reviewers must be account UUIDs in braces. The repository's default reviewers are added to a new pull request |
| Verdict on a request | Commit status `Pledge` (`success` or `failed`). A failure also posts the findings as a note on the merge request, because a status holds 255 characters | Build status with key `pledge` (`SUCCESSFUL` or `FAILED`), and the findings as a pull request comment on failure |
| A fix that is blocked | Issue labelled `pledge`, updated in place | **Nothing is posted.** Bitbucket Cloud retired its issue tracker (its API description has no issue endpoints; Atlassian's notice, seen only as a search result, gives 20 August 2026), and a blocked fix has no pull request to comment on. The reason is on the finding on Pledge's status page, the signed record says `blocked`, and the job's note says so |
| Webhook check | `X-Gitlab-Token`, or, when the configured value starts with `whsec_`, the signing token GitLab 19.0 introduced (HMAC-SHA256 over id, timestamp and body; deliveries more than five minutes old are refused) | `X-Hub-Signature: sha256=<hex>`; the example in Bitbucket's documentation is a test case |
| Events used | `Push Hook`; `Merge Request Hook` with action `open`, `reopen`, `update` (only when it carries `oldrev`, that is, new commits), `merge`, `close` | `repo:push`; `pullrequest:created`, `updated`, `push`, `fulfilled`, `rejected` |
| Rescan after a push | Only the changed files, unless GitLab truncated the commit list (more than 20 commits), then everything | Always everything: the payload lists no files |

Tested: each client against its stand-in (`go test ./internal/gitlab/... ./internal/bitbucket/...`); the whole path for both hosts in `internal/orchestrator` (`TestRegisterScanFixMergeOnOtherForges`), with every webhook built in the host's own shape and passed through verification; the web endpoints, the registration form and its CSRF check in `internal/web`; the configuration in `internal/serve`; the new `forge` column in both stores, including a PostgreSQL database created by the previous release.

Limits that are decisions, not gaps:

- One token per host per Pledge server. A GitLab group token or a Bitbucket workspace token covers many repositories; separate tokens per repository are not supported.
- A repository name belongs to one host. `acme/web` cannot be registered on GitLab while a GitHub `acme/web` is installed.
- A delivery acts only on repositories of the host whose secret signed it.
- Bitbucket pull requests from forks are not checked: Bitbucket Cloud keeps no ref for them in the destination repository.
- The token is passed to git on the command line of each call as a request header, as the GitHub client does. It is never written to a clone's configuration and is masked in errors, but it is visible in the process list of the machine Pledge runs on while git runs.

Not verified, in rough order of how likely each is to matter on first contact:

- **Bitbucket webhook payloads.** The field names Pledge reads (`push.changes[].new.{type,name,target.hash}`, `pullrequest.{id,source,destination}`, `repository.full_name`) come from the pull request object in the API description and from search-result summaries of the "Event payloads" page, not from the page itself. The `X-Event-Key` values are the ones the API description lists for webhook subscriptions.
- Whether a Bitbucket pull request update that omits `reviewers` clears them. Pledge always sends the current list back, which is right either way.
- Whether Bitbucket's `q=source.branch.name="…"` filter is spelled as the filtering guide suggests. Pledge checks every returned pull request itself and follows the pages, so a filter that is ignored costs time, not correctness; one that is rejected with an error would stop pull requests from being opened.
- GitLab commit statuses for merge requests from forks. The status is posted without a branch name there, and GitLab may answer 404; the check job would then fail.
- The scopes and role each token needs (given in SELF_HOSTING.md) were never exercised, nor were rate limits, pagination beyond what the stand-ins do, or GitLab's 409 on concurrent status updates beyond a simulated one.
- GitLab's "push rules" or Bitbucket's branch restrictions rejecting Pledge's commit author or its force-push to its own `pledge/` branch.

## From the plan, not achievable in code

A first paid pilot, the merge rate and wrong-fix rate on customers' repositories, and time to first pull request after install all need real users.
