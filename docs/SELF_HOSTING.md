# Running Pledge yourself

`pledge serve` is one process: the web front end and the job workers. It needs PostgreSQL for state and a Docker daemon to build and run the services it tests.

## 1. Create the GitHub App

In your organisation's settings, create a GitHub App with:

| Setting | Value |
|---|---|
| Webhook URL | `https://<your host>/webhooks/github` |
| Webhook secret | a random string; you give the same value to Pledge |
| Repository permissions | Contents: read and write. Pull requests: read and write. Issues: read and write. Checks: read and write. Metadata: read. |
| Events | Push, Pull request, Installation, Installation repositories |

Generate a private key for the App and keep the `.pem` file.

## 2. Configure

| Variable | Meaning |
|---|---|
| `PLEDGE_GITHUB_APP_ID` | The App's numeric ID. Required, unless only GitLab or Bitbucket is used (below). |
| `PLEDGE_GITHUB_PRIVATE_KEY_FILE` | Path to the App's `.pem` key. Required with the App ID. |
| `PLEDGE_GITHUB_WEBHOOK_SECRET` | The webhook secret. Required with the App ID. Deliveries without a valid signature are refused. |
| `PLEDGE_ADMIN_TOKEN` | Operator sign-in token, 16 characters or more. Required. |
| `PLEDGE_BASE_URL` | Public URL. Used for record links; `https://` turns on secure cookies. |
| `PLEDGE_DATABASE_URL` | PostgreSQL URL. Without it, state is kept in memory and lost on restart. |
| `PLEDGE_GITHUB_API_URL`, `PLEDGE_GITHUB_URL` | Set both for GitHub Enterprise Server. |
| `PLEDGE_SIGNING_KEY`, `PLEDGE_SIGNING_KEY_ID` | Where the record-signing seed is kept, and its name in records. Created on first start. Back it up. |
| `PLEDGE_DEFAULT_PLAN` | Plan given to private repositories on install: `none`, `team` or `enterprise`. |
| `PLEDGE_WORKERS` | Concurrent jobs. Default 2. |
| `PLEDGE_TLS_CERT_FILE`, `PLEDGE_TLS_KEY_FILE` | Serve HTTPS directly, with the hybrid key exchange preferred. Without them Pledge serves plain HTTP for a proxy in front to terminate; that proxy then decides the key exchange. |
| `PLEDGE_SELF_TLS` | `prefer` (default): every connection Pledge makes or accepts offers the hybrid first and still accepts a classical peer. `strict`: only hybrid groups and TLS 1.3, in and out; a peer without the hybrid (a database on OpenSSL 3.0, an old client) is refused, and the service will not start if its database cannot do the hybrid. |
| `PLEDGE_LISTEN` | Default `:8080`. |

### GitLab

Pledge works with gitlab.com or your own GitLab through one access token. GitHub's settings above are then needed only if you use GitHub as well.

1. Create a **project access token** (one project) or a **group access token** (every project in the group) with the `api` and `write_repository` scopes and the Developer role. If your settings stop Developers from creating branches or merge requests, give it Maintainer.
2. In the project or group, add a webhook: URL `https://<your host>/webhooks/gitlab`, triggers **Push events** and **Merge request events**. On GitLab 19.0 or later, generate a **signing token** and give Pledge that value (it starts with `whsec_`); GitLab then signs each delivery and Pledge checks the signature and its age. On older versions set a **secret token**, which GitLab sends back as plain text.
3. Sign in to Pledge and add each project under "Add a repository" on the first page, as `group/project` (subgroups allowed). GitLab does not tell Pledge which projects exist; nothing is scanned until you add it.

| Variable | Meaning |
|---|---|
| `PLEDGE_GITLAB_TOKEN` | The access token. Setting it turns GitLab on. |
| `PLEDGE_GITLAB_WEBHOOK_SECRET` | The webhook's signing token (`whsec_...`) or secret token. Required with the token. Pledge checks the one you give it here. |
| `PLEDGE_GITLAB_URL` | Your instance, for example `https://gitlab.example.com`. Default `https://gitlab.com`. |

Merge requests carry the labels and reviewers from the policy; reviewers are GitLab user names. The verdict on a merge request is a commit status named `Pledge`. A fix that cannot be made opens an issue labelled `pledge`.

### Bitbucket Cloud

1. Create a **repository access token**, or a project or workspace access token to cover more repositories, with the scopes `repository:write` and `pullrequest:write`.
2. In the repository (or workspace) settings add a webhook: URL `https://<your host>/webhooks/bitbucket`, a **secret**, and the triggers for a repository push and for a pull request being created, updated, merged and declined.
3. Sign in to Pledge and add each repository under "Add a repository", as `workspace/repository`.

| Variable | Meaning |
|---|---|
| `PLEDGE_BITBUCKET_TOKEN` | The access token. Setting it turns Bitbucket on. |
| `PLEDGE_BITBUCKET_WEBHOOK_SECRET` | The webhook's secret. Required with the token. Deliveries without a valid `X-Hub-Signature` are refused. |
| `PLEDGE_BITBUCKET_API_URL`, `PLEDGE_BITBUCKET_URL` | Defaults `https://api.bitbucket.org/2.0` and `https://bitbucket.org`. There is normally no reason to set them. |

What differs on Bitbucket:

- Pull requests have no labels; `pull_requests.labels` in the policy is ignored there.
- `pull_requests.reviewers` must hold account UUIDs in braces, for example `"{504c3b62-8120-4f0c-a7bc-87800b9d6f70}"`. The repository's default reviewers are added to each new pull request.
- Bitbucket Cloud no longer has an issue tracker, so a fix that cannot be made is not posted anywhere on Bitbucket. Look for it under "blocked" on the repository's page in Pledge.
- Pull requests from forks are not checked.
- After a push the whole repository is scanned, since Bitbucket does not say which files changed.

For both hosts: one token per host per Pledge server; a repository is removed with the button on its page (its records are kept); and a webhook is acted on only for repositories you have added on that host. The Compose file and the Helm chart in `deploy/` do not pass these variables yet, and both still expect a GitHub App: add the variables to the `pledge` service's environment yourself.

### Model back end

Recipes need no model. A model is used only to trace a setting to its source when deterministic tracing fails, and to repair a failed attempt.

| Variable | Meaning |
|---|---|
| `PLEDGE_MODEL_BACKEND` | empty (recipes only), `vllm`, or `anthropic` |
| `PLEDGE_VLLM_URL` | OpenAI-compatible endpoint, for example `http://vllm:8000/v1` |
| `PLEDGE_MODEL_STRONG`, `PLEDGE_MODEL_SMALL` | Model names |
| `ANTHROPIC_API_KEY` | For the `anthropic` back end |

With `vllm`, no source code leaves your network.

## 3. Deploy

**One host**, with Docker Compose:

```bash
cd deploy/compose
```

```bash
cp .env.example .env
```

```bash
docker compose --env-file .env up -d
```

**Kubernetes**, with the Helm chart. Create a Secret named `pledge` with the keys `github-app-key`, `webhook-secret`, `admin-token` and `database-url`, then:

```bash
helm install pledge deploy/helm/pledge --set github.appID=<id> --set baseURL=https://<your host>
```

Set `vllm.enabled=true` and `model.backend=vllm` to run an open-weights model on a GPU node.

The sandbox is a private Docker daemon and runs privileged. It is the only privileged container. Test containers started inside it have no network.

## 4. Use

Open the base URL, sign in with the operator token, and install the App on a repository. The first scan appears within a minute. From a repository's page you can start a fix, edit the policy, turn on automatic pull requests, and download the evidence bundle.

`GET /keys` publishes the public half of the signing key. `GET /usage.csv?month=2026-12` is the monthly usage statement.

## What has and has not been exercised

The service is tested end to end against an in-process stand-in for GitHub that checks the App's signatures and serves real git repositories. It has not been installed on github.com. GitLab and Bitbucket Cloud support is tested the same way, against stand-ins written from each service's documentation. Neither real service has been contacted, so expect differences on first use and read the list in [STATUS.md](STATUS.md) first. The Helm chart is checked for structure by `deploy/deploytest`; it has not been linted with `helm` or installed on a cluster. See [STATUS.md](STATUS.md).
