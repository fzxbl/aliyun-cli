# Aliyun CLI MCP sidecar

Build from the repository root. Both executables must use the same pinned OpenAPI metadata.

```sh
git submodule update --init --depth 1 aliyun-openapi-meta
go generate ./bundledmeta
go test -race -tags aliyun_cli_packed_meta ./cmd/aliyun-mcp
go build -tags aliyun_cli_packed_meta -o out/aliyun ./main
go build -tags aliyun_cli_packed_meta -o out/aliyun-mcp ./cmd/aliyun-mcp
```

Install both binaries in `/usr/local/bin` and run `aliyun-mcp` as a non-root user with a writable temporary directory.

## Managed A2A interactions

Run a dedicated instance for one execution Agent. Keep the bearer check on every request to `/aliyun/mcp` and use a protected transport between the Agent and the sidecar. Set a fresh `ALIYUN_MCP_TOKEN` and a different `A2A_MCP_SECRET`, each at least 32 bytes. The Agent and the sidecar must agree on both. Set `MCP_ALLOWED_USERS` to the comma-separated business identities that may call this instance.

Managed mode uses the official Go SDK and stateful Streamable HTTP with MCP `2025-11-25`. Advertise `elicitation.form` for protected operations and `elicitation.url` for per-user login. Preserve `Mcp-Session-Id` after initialization. Disable SSE buffering at the proxy and route all MCP requests in a session to the same replica. Idle sessions close after five minutes. This routing requirement applies only to the MCP endpoint. Any replica sharing the OAuth state can handle the browser callback.

Set `MCP_CONFIRM_CONFIG` to an inline JSON object. Replace the issuer, Agent ID, trusted Runtime origin, skill and resource with the values configured in Agent Manager. An example AK scope forces a confirmation on the read-only STS identity lookup so you can verify delivery without changing a resource.

```json
{
  "issuer": "0123abcd",
  "agent_id": "00000000-0000-4000-8000-000000000001",
  "url": "https://ops-runtime.example.com",
  "secret_env": "A2A_MCP_SECRET",
  "service": "ops",
  "scopes": [{
    "skill_id": "aliyun.caller",
    "resource": "aliyun/sts",
    "tool": "call_api",
    "effect": "write",
    "bindings": {"product": "sts", "action": "GetCallerIdentity", "region": "cn-hangzhou"}
  }]
}
```

- `ALIYUN_MODE=ak` exposes `call_api` only. Supply the RAM credentials described below. Each scope must bind `product`, `action` and `region`. No Feishu credentials or Redis connection are required. The Feishu callback is disabled and `GET /ready` works without Redis.
- `ALIYUN_MODE=oauth` requires the original user's signed Feishu `user_id` in the same tenant. Set `REDIS_ADDR`, `REDIS_PASSWORD`, optional `REDIS_USERNAME` and the RAM OAuth settings below. Route `GET /aliyun/oauth/callback` to a replica of this service. Leave the Feishu credentials unset. For fixed `read` or `write` scopes, the sidecar exposes only `call_tool` and requires the exact upstream tool name in `bindings.action`.
- `read` permits only catalog-classified reads in AK mode or explicit `ALIYUN_OAUTH_SAFE_TOOLS` in OAuth mode. Sensitive AK reads still require confirmation. `write` always requires confirmation. For confirmed operations the generic card shows the signed arguments, so parameters the legacy renderer would mask are rejected before dispatch.
- Startup fails when a scope targets the wrong tool, omits a binding, or declares an operation as a read without a corresponding catalog or OAuth allowlist entry. AK mode only passes parameters recognized by the bound API metadata. The sidecar disables CLI transport and throttling retries. If a response is lost, verify the cloud operation outcome before submitting a new request.
- Every managed tool invocation requires a verified delegation in the MCP metadata. When local policy requires approval, the tool sends an MCP `elicitation/create` form on the current session and waits for the entry channel to collect the original user's decision. After an `accept` result with `approve=true`, the sidecar must redeem the decision once through `POST /v1/confirmations/{operationId}/claim` for the same signed operation and argument digest. The configured decision service provides this application-level authorization check. Missing or invalid configuration, rejection, timeout and claim failure never trigger a legacy card. An unconfigured legacy instance rejects delegated requests.

### Let the OAuth sidecar decide which calls need approval

For personal OAuth, replace the entire `scopes` array with `[{"skill_id":"*","tool":"*","resource":"*","effect":"managed","bindings":{}}]`. This single scope lets the execution Agent discover the user's upstream tools through `list_tools` with empty arguments and invoke one by name with `call_tool`. Both require a signed `managed` request and the user's RAM grant. Configure the entry application to accept the official OAuth sign-in URL for either operation. Shared AK deployments reject this scope.

Only `list_tools` and exact matches in `ALIYUN_OAUTH_SAFE_TOOLS` can proceed without an operation approval. Leave this list empty to require approval for every `call_tool`. Discovery and approval do not grant RAM permissions.

For OAuth login the sidecar sends an MCP `elicitation/create` in `url` mode. The entry application presents the private sign-in link outside the model. Keep it out of HTTP logs. An `accept` response means that the user agrees to open the link. The sidecar also requires a single-use browser callback and successful PKCE exchange before caching or using a RAM token. If a callback arrives early, the sidecar waits for URL acceptance before exchanging the code. A refusal, expiry or failed exchange stops the call. Login alone never approves an operation.

Managed Redis keys are separate from legacy keys and scoped to issuer, execution Agent and service. Replicas must share Redis and `ALIYUN_SESSION_KEY`. A user can reuse a session across entry applications only within the same signed tenant, user ID, OAuth client and upstream.

## Legacy gateway and Feishu setup

Leave `MCP_CONFIRM_CONFIG` unset for legacy operation.

Only a trusted gateway may call `POST /aliyun/mcp` on port 8889. Set `ALIYUN_MCP_TOKEN` to a random bearer secret of at least 32 characters. The gateway must authenticate users and replace `params._meta.identity_id` on every tool call with the business ID and `params._meta.feishu_<type>` with the same user’s verified Feishu recipient ID (`ALIYUN_FEISHU_IDENTITY_TYPE`: open_id by default, user_id or union_id). Anyone holding the bearer can impersonate an allowed requester. Use TLS or a protected network, and configure timeouts for up to five minutes per human interaction plus execution.

Set `MCP_ALLOWED_USERS` to comma-separated business IDs and configure `FEISHU_APP_ID`, `FEISHU_APP_SECRET`, `FEISHU_CARD_ENCRYPT_KEY`, `REDIS_ADDR`, `REDIS_PASSWORD` and optionally `REDIS_USERNAME`. Use an isolated Redis instance or database per environment. The Feishu app must be able to send private messages. Forward signed interactive callbacks with `value.ns=aliyun` to `POST /aliyun/feishu/callback`, preserving the body and X-Lark headers. Keep this route private. Readiness at `GET /ready` checks Redis.

## Shared RAM credentials

Set `ALIYUN_MODE=ak`, `ALIBABA_CLOUD_ACCESS_KEY_ID` and `ALIBABA_CLOUD_ACCESS_KEY_SECRET`. Every allowlisted requester can exercise the shared principal's permissions and approve their own operations. Use a dedicated least-privilege identity. The CLI runs with a fresh temporary HOME and receives only its own credentials and command settings.

Use `describe_api` with a product and optional action to inspect the bundled catalog. Use `call_api` with a product, PascalCase action, region and optional flat scalar parameters. For example, `{"product":"sts","action":"GetCallerIdentity","region":"cn-hangzhou"}`. Local commands, plugins and arbitrary CLI flags are unavailable. Ordinary reads require matching read metadata. Sensitive names or response fields, mutations and unclassified operations require confirmation. Classification is heuristic. Enforce hard permission boundaries in RAM.

## Per-user RAM OAuth

Set `ALIYUN_MODE=oauth` and remove both static credentials. Set `ALIYUN_OAUTH_CLIENT_ID`, an optional `ALIYUN_OAUTH_CLIENT_SECRET`, `ALIYUN_OAUTH_REDIRECT_URI`, `ALIYUN_MCP_UPSTREAM` and a shared `ALIYUN_SESSION_KEY` generated with `openssl rand -base64 32`. The OAuth 2.1 application must allow the `/acs/mcp-server` scope and the registered HTTPS redirect URI ending in `/aliyun/oauth/callback`. Route that path to this process without logging query strings. Use a Streamable HTTP URL for an official Alibaba Cloud CN OpenAPI MCP server.

Use `call_tool` with `action` and `parameters`. Legacy mode also offers `list_tools` for discovery. Optional `ALIYUN_OAUTH_SAFE_TOOLS` is an exact comma-separated list of audited, non-sensitive read-only tool names. Every other tool requires a separate confirmation. Each user signs in via a private Feishu link. A single-use state and PKCE bind the browser response to the waiting request. Access tokens are encrypted with AES-GCM. Legacy sessions are scoped to the Feishu app, requester, OAuth client and upstream. Refresh tokens are discarded. No static credential fallback is used.
