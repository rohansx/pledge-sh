# Adding a stack

A stack is one package under `internal/stacks/<name>` that registers itself in `init()`. `internal/stacks/nginx` is the reference implementation; read it first.

## What a stack implements

| Interface | Purpose | Required |
|---|---|---|
| `stack.Stack` | `Detect` finds endpoints with deterministic parsers. No model, no text search. | Yes |
| `stack.Fixer` | `Fix` applies the recipe as structured edits to the working copy. | For fixable stacks |
| `stack.Rigger` | `Rig` says how to run the endpoint in the sandbox, in order of fidelity. | For verifiable stacks |
| `stack.GroupSyntax` | Renders and parses group lists, used when the list is defined in another file. | When lists can be templated |

## Rules

1. **Tests first, on real repositories.** Pin a real open-source repository by commit in `internal/realrepo`, write the failing test, then the code. Add an end-to-end test through `fix.Engine` that runs in Docker.
2. **Facts, not guesses.** Fill `finding.Endpoint` only with what the files say. Leave the library version empty when unknown; the sandbox reads it from the running container (`Rig.VersionCmd`, `Rig.ParseVersion`).
3. **Endpoint IDs survive edits.** Derive them with `finding.MakeID` from the file and a position-independent discriminator, never from line numbers.
4. **Structured edits only.** Parse, change the exact byte range, re-parse the result. An edit that changes unrelated bytes is a bug.
5. **`Fix` is idempotent from a pristine copy.** The engine restores the working copy before each retry. Return `*stack.Blocked` when no change in the repository can help, `*stack.Unresolved` when the value comes from a template, `*stack.NoChange` when nothing needs changing.
6. **Never read or write secrets.** Go through `repo.Repo`; it refuses key and secret paths.
7. **The harness decides.** A recipe never asserts success. Group strings are whatever passes T1 to T9 for that library version.
8. **Say what was tested.** The first entry of `Rig.Notes` starts with the rig kind and a colon (`build:`, `full:`, `fragment:`, `extract:`) and states plainly what was and was not started.

## Recipe contents

Each recipe covers: preconditions (library version, read live when possible), prerequisite steps (base image upgrade through `image.Upgrade`), the edit, the fallback profile (from `policy.KX`), the observability step (log the negotiated group), and expected test results (the harness suite).

## Other layers

SSH and authentication endpoints set `Endpoint.Layer` and register a classifier with `finding.RegisterClassifier` and a test suite with `verify.RegisterSuite`; their rigs name the suite in `Rig.Suite`. Suites return a `harness.Report` so records and pull requests treat every layer alike.

## Outbound endpoints

An endpoint with `Direction == finding.Outbound` is a TLS client, and a server rig cannot judge it. Return a rig with `Rig.Client` set: the container holds a generated client carrying the endpoint's TLS settings and only has to stay alive; `ClientRig.Connect` is run inside it once per test server with the server's `host:port` and certificate name appended. Mount the certificates to trust with `FileMount{Cert: "roots"}`. The client suite (`harness.RunClient`, tests C1 to C7) records the ClientHello the client sends. `internal/stacks/node/rig.go` is the shortest example. State in the first rig note what was carried and that the client's real peers were not contacted, and add `stack.OutboundNote` to the change.

## Managed services

A service that cannot run in a container returns a rig with `Staging` set when the policy nominates a staging endpoint (`Endpoint.Attrs["staging"]`), and `*stack.ErrNoRig` otherwise. Without a baseline the finding is reported as unverified and no change is made.

A managed service whose findings rest on the provider's documentation registers its own classifier with `finding.RegisterStackClassifier`, and keeps every documented name in one file with the source URL and the date beside it (`internal/stacks/gcp/facts.go`). Where the documentation cannot be confirmed, the stack proposes nothing and says what could not be confirmed (`internal/stacks/azure`).
