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

## Trust boundary

Only a trusted gateway may call `POST /aliyun/mcp` on port 8889. Set `ALIYUN_MCP_TOKEN` to a random bearer secret of at least 32 characters. The gateway must authenticate users and replace `params._meta.identity_id` on every tool call with the business ID and `params._meta.feishu_<type>` with the same user’s verified Feishu recipient ID (`ALIYUN_FEISHU_IDENTITY_TYPE`: open_id by default, user_id or union_id). Anyone holding the bearer can impersonate an allowed requester. Use TLS or a protected network, and configure timeouts for up to five minutes per human interaction plus execution.

Set `MCP_ALLOWED_USERS` to comma-separated business IDs and configure `FEISHU_APP_ID`, `FEISHU_APP_SECRET`, `FEISHU_CARD_ENCRYPT_KEY`, `REDIS_ADDR`, `REDIS_PASSWORD` and optionally `REDIS_USERNAME`. Use an isolated Redis instance or database per environment. The Feishu app must be able to send private messages. Forward signed interactive callbacks with `value.ns=aliyun` to `POST /aliyun/feishu/callback`, preserving the body and X-Lark headers. Keep this route private. Readiness at `GET /ready` checks Redis.

## Shared RAM credentials

Set `ALIYUN_MODE=ak`, `ALIBABA_CLOUD_ACCESS_KEY_ID` and `ALIBABA_CLOUD_ACCESS_KEY_SECRET`. Every allowlisted requester can exercise the shared principal's permissions and approve their own operations. Use a dedicated least-privilege identity. The CLI runs with a fresh temporary HOME and receives only its own credentials and command settings.

Use `describe_api` with a product and optional action to inspect the bundled catalog. Use `call_api` with a product, PascalCase action, region and optional flat scalar parameters. For example, `{"product":"sts","action":"GetCallerIdentity","region":"cn-hangzhou"}`. Local commands, plugins and arbitrary CLI flags are unavailable. Ordinary reads require matching read metadata. Sensitive names or response fields, mutations and unclassified operations require confirmation. Classification is heuristic. Enforce hard permission boundaries in RAM.

## Per-user RAM OAuth

Set `ALIYUN_MODE=oauth` and remove both static credentials. Set `ALIYUN_OAUTH_CLIENT_ID`, an optional `ALIYUN_OAUTH_CLIENT_SECRET`, `ALIYUN_OAUTH_REDIRECT_URI`, `ALIYUN_MCP_UPSTREAM` and a shared `ALIYUN_SESSION_KEY` generated with `openssl rand -base64 32`. The OAuth 2.1 application must allow the `/acs/mcp-server` scope and the registered HTTPS redirect URI ending in `/aliyun/oauth/callback`. Route that path to this process without logging query strings. Use a Streamable HTTP URL for an official Alibaba Cloud CN OpenAPI MCP server.

Use `list_tools` to discover the configured server's tools, then `call_tool` with `action` and `parameters`. Optional `ALIYUN_OAUTH_SAFE_TOOLS` is an exact comma-separated list of audited, non-sensitive read-only tool names. Every other tool requires a separate confirmation. Each user signs in via a private Feishu link. A single-use state and PKCE bind the browser response to the waiting request. Access tokens are encrypted with AES-GCM and scoped to the Feishu app, requester, OAuth client and upstream. Refresh tokens are discarded. No static credential fallback is used.
