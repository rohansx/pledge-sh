# What works, what was verified, and what was not

Last updated 4 December 2026. "Verified" below means a test in this repository ran it and passed; it names the real repository where one was used.

## Evaluation set

`pledge eval` runs 108 cases: 84 on 71 real repositories pinned by commit, and 24 on seeded trees. Each case states the outcome a careful engineer would expect (fixed, ready, blocked or unverified) and is scored by the harness, never by a model's claim. 70 cases expect a fix; 38 expect something else (19 blocked, 14 unverified, 5 ready).

Last full run, all 108 in one go (4 December 2026): **108 of 108 correct, 0 unsafe**, with no model configured (recipes and deterministic tracing only).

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
| Kubernetes ingress | NickKeller/NginxIngressController, sergelogvinov/gitops-examples | The directives on stock nginx. **No ingress controller image was run.** |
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

- **Outbound (client) TLS** in Go, Node.js and Python is now proved by extraction; see the next section. Outbound endpoints of every other stack (Envoy upstreams, Kubernetes backend TLS, Java, Rust) are still detected only and end as "unverified".
- The AWS post-quantum policy names were checked on 3 December 2026 against the `SslPolicy` enum of the AWS CDK (AWS's own repository), not against the AWS user guide, which could not be fetched from this environment. Both names Pledge writes exist. Two things that check showed and that were left as they are: the FIPS policy Pledge writes (`ELBSecurityPolicy-TLS13-1-2-FIPS-PQ-2025-09`) is not the one AWS recommends for FIPS (`ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09`), and a TLS 1.3-only post-quantum policy exists (`ELBSecurityPolicy-TLS13-1-3-PQ-2025-09`) that Pledge's list does not use.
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
- The Google edit was never applied: no test ran `terraform validate`, and the provider version a module pins is not checked against 7.34.0.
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
- An outbound GODEBUG setting with no client configuration of its own (`tlsmlkem=0` in a Dockerfile or go.mod of a program that only dials out) still ends as "unverified".
- The test servers listen on the job network's gateway address, so the worker must share a network namespace with the Docker daemon. Other runtimes (gVisor, Firecracker) were not tried.
- Where a test image was named in place of the repository's own, the repository's image was never run. The rig note in each record names the image used.

## Version 2: SSH

Verified on splunk/eventgen, drduh/config, roots/trellis and ovh/the-bastion, against OpenSSH 9.6p1, 10.2p1 and 10.6p2 (the last built from the openssh-portable source tag, because no distribution package had it).

- Key exchange: `KexAlgorithms` moved to `mlkem768x25519-sha256`, proved by a wire-level SSH probe and the real `ssh` client.
- Host keys, phase one: the `ssh-mldsa44-ed25519` key is added beside the existing keys. Phase two (removing the classical keys) is blocked while any committed `known_hosts` entry is classical.
- `pledge report ssh` lists what a rotation would lock out.

Not done: client `ssh_config` files are reported, never rewritten. User keys are inventory only. Ansible tasks and manual steps the recipe emits are not executed in the test. OpenSSH 10.4 and 10.5 were never run.

## Version 3: authentication

Verified on minio/operator, cert-manager/istio-csr, hashicorp/terraform-aws-vault, hashicorp-education/learn-vault-pki-engine, coreos/etcd-operator, smallstep/certificates, ananay/apple-auth, sideshow/apns2, bradleyfalzon/ghinstallation and apple/app-store-server-library-python.

- Certificate and CA keys: classical keys below the stopgap move to P-384 or RSA-3072 and above. The proof generates a throwaway CA and leaf with the configured parameters in OpenSSL 3.5 and checks the chain and a handshake. **cert-manager, cfssl, step-ca, Vault, Terraform and ACM PCA themselves were never run.**
- ML-DSA certificates are produced only for plain OpenSSL commands, and only when the policy asks for the target. Every other tool gets a blocker that names the missing support.
- Token signing is never changed. `pledge report auth` lists each signing site, what the library supports, and measured token sizes (an ML-DSA-65 token is 5,100 bytes and does not fit a 4,096-byte cookie).

Known misses: files whose names look like secrets (`credentials.py`, `*-tls-secret.yaml`) are never read, so signing code or certificates inside them are not found. Algorithms passed through variables across files are not traced.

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
