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
| `PLEDGE_GITHUB_APP_ID` | The App's numeric ID. Required. |
| `PLEDGE_GITHUB_PRIVATE_KEY_FILE` | Path to the App's `.pem` key. Required. |
| `PLEDGE_GITHUB_WEBHOOK_SECRET` | The webhook secret. Required. Deliveries without a valid signature are refused. |
| `PLEDGE_ADMIN_TOKEN` | Operator sign-in token, 16 characters or more. Required. |
| `PLEDGE_BASE_URL` | Public URL. Used for record links; `https://` turns on secure cookies. |
| `PLEDGE_DATABASE_URL` | PostgreSQL URL. Without it, state is kept in memory and lost on restart. |
| `PLEDGE_GITHUB_API_URL`, `PLEDGE_GITHUB_URL` | Set both for GitHub Enterprise Server. |
| `PLEDGE_SIGNING_KEY`, `PLEDGE_SIGNING_KEY_ID` | Where the record-signing seed is kept, and its name in records. Created on first start. Back it up. |
| `PLEDGE_DEFAULT_PLAN` | Plan given to private repositories on install: `none`, `team` or `enterprise`. |
| `PLEDGE_WORKERS` | Concurrent jobs. Default 2. |
| `PLEDGE_LISTEN` | Default `:8080`. |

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

The service is tested end to end against an in-process stand-in for GitHub that checks the App's signatures and serves real git repositories. It has not been installed on github.com. The Helm chart is checked for structure by `deploy/deploytest`; it has not been linted with `helm` or installed on a cluster. See [STATUS.md](STATUS.md).
