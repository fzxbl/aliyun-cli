package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fzxbl/mcp-toolify/confirmclient"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type testElicitor func(context.Context, *mcp.ElicitParams) (*mcp.ElicitResult, error)

func (f testElicitor) Elicit(ctx context.Context, p *mcp.ElicitParams) (*mcp.ElicitResult, error) {
	return f(ctx, p)
}

func formResult(t *testing.T, p *mcp.ElicitParams, approve bool) *mcp.ElicitResult {
	t.Helper()
	if p.Mode != "form" || p.URL != "" || p.RequestedSchema == nil {
		t.Error("expected approval form")
	}
	if !approve {
		return &mcp.ElicitResult{Action: "decline"}
	}
	return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"approve": true}}
}

// Use the same signed envelope and one-time claim as the entry runtime.
func delegatedRequest(t *testing.T, args, bindings object, effect string, approve bool) (*confirmclient.Client, *mcp.CallToolRequest, *atomic.Int32) {
	t.Helper()
	return delegatedUserRequest(t, args, bindings, effect, approve, "alice", "tenant")
}

func delegatedUserRequest(t *testing.T, args, bindings object, effect string, approve bool, user, tenant string) (*confirmclient.Client, *mcp.CallToolRequest, *atomic.Int32) {
	t.Helper()
	tool := "call_api"
	if args["product"] == nil {
		tool = "call_tool"
	}
	return signedToolRequest(t, tool, args, bindings, effect, approve, user, tenant)
}

func signedToolRequest(t *testing.T, tool string, args, bindings object, effect string, approve bool, user, tenant string) (*confirmclient.Client, *mcp.CallToolRequest, *atomic.Int32) {
	t.Helper()
	identity := user
	if identity == "" {
		identity = "ou_alice"
	}
	raw, _ := json.Marshal(args)
	secret := strings.Repeat("s", 32)
	hash := fmt.Sprintf("sha256:%x", sha256.Sum256(raw))
	expires := time.Now().Add(2 * time.Minute).Truncate(time.Second)
	claims, _ := json.Marshal(object{
		"iss": "1234abcd", "aud": "confirm", "agentId": "cloud", "entryAgentId": "entry", "rootTaskId": "root",
		"appId": "cli_entry", "operationId": "op", "taskId": "op", "identityId": identity, "tenantKey": tenant,
		"senderTenantKey": tenant, "openId": "ou_alice", "userId": user, "tool": tool, "service": "ops",
		"resource": "test", "skillId": "cloud.call", "effect": effect, "argsDigest": hash, "exp": expires.Unix(),
	})
	payload := base64.RawURLEncoding.EncodeToString(claims)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(payload))
	envelope := payload + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	var requests atomic.Int32
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Confirm-Context") != envelope {
			t.Error("lost delegation")
		}
		var binding struct{ OperationID, Digest string }
		if r.Method != http.MethodPost || r.URL.Path != "/v1/confirmations/op/claim" ||
			json.NewDecoder(r.Body).Decode(&binding) != nil || binding.OperationID != "op" || binding.Digest != hash {
			t.Errorf("unexpected claim %s %s %+v", r.Method, r.URL.Path, binding)
			w.WriteHeader(400)
			return
		}
		if requests.Add(1) != 1 || !approve {
			w.WriteHeader(409)
			return
		}
		record := object{"confirmationId": "cid", "operationId": "op", "digest": hash, "effect": "EXECUTE", "state": "CONFIRMED", "expiresAt": expires}
		json.NewEncoder(w).Encode(record)
	}))
	t.Cleanup(endpoint.Close)
	scope := object{"skill_id": "cloud.call", "tool": tool, "resource": "test", "effect": effect, "bindings": bindings}
	if effect == "managed" {
		scope = object{"skill_id": "*", "tool": "*", "resource": "*", "effect": "managed", "bindings": object{}}
	}
	cfg, _ := json.Marshal(object{"issuer": "1234abcd", "agent_id": "cloud", "url": endpoint.URL, "secret_env": "A2A_MCP_SECRET", "service": "ops", "scopes": []object{scope}})
	t.Setenv("MCP_CONFIRM_CONFIG", string(cfg))
	t.Setenv("A2A_MCP_SECRET", secret)
	t.Setenv("ALIYUN_MCP_TOKEN", strings.Repeat("t", 32))
	client, err := confirmclient.FromEnv(os.Getenv("ALIYUN_MCP_TOKEN"))
	if err != nil || client == nil {
		t.Fatal("invalid client", err)
	}
	meta := mcp.Meta{"identity_id": identity, "feishu_open_id": "ou_alice", "yes": true, "infra.example.com/confirm": object{"context": envelope}}
	return client, &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: tool, Meta: meta, Arguments: raw}}, &requests
}

func TestDelegatedAK(t *testing.T) {
	for _, tc := range []struct {
		name, action, effect string
		approve, execute     bool
		forms, claims        int32
	}{
		{"normal read", "DescribeInstances", "read", false, true, 0, 0},
		{"forced approval", "DescribeInstances", "write", true, true, 1, 1},
		{"sensitive read", "DescribeInstanceVncUrl", "read", false, false, 1, 0},
		{"denied", "DeleteInstance", "write", false, false, 1, 0},
		{"confirmed", "DeleteInstance", "write", true, true, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			params := object{"InstanceId": "i-test"}
			if tc.action == "DescribeInstances" {
				params = object{"PageSize": 10}
			}
			args := object{"action": tc.action, "region": "cn-hangzhou", "product": "ecs", "parameters": params}
			bindings := object{"product": "ecs", "action": tc.action, "region": "cn-hangzhou"}
			_, req, hits := delegatedRequest(t, args, bindings, tc.effect, tc.approve)
			t.Setenv("ALIYUN_MODE", "ak")
			t.Setenv("MCP_ALLOWED_USERS", "alice")
			t.Setenv("ALIBABA_CLOUD_ACCESS_KEY_ID", "mock-id")
			t.Setenv("ALIBABA_CLOUD_ACCESS_KEY_SECRET", "mock-secret")
			for _, k := range []string{"FEISHU_APP_ID", "FEISHU_APP_SECRET", "FEISHU_CARD_ENCRYPT_KEY", "REDIS_ADDR", "REDIS_PASSWORD"} {
				t.Setenv(k, "")
			}
			s := serviceFromEnv()
			if s.db != nil || s.feishu != nil {
				t.Fatal("managed AK must not initialize a legacy sender")
			}
			s.cli = t.TempDir() + "/aliyun"
			if err := os.WriteFile(s.cli, []byte(`#!/bin/sh
test "$ALIBABA_CLOUD_THROTTLING_RETRY_ENABLED" = false || exit 1
test "$7 $8" = "--retry-count 0" || exit 1
echo ran >> "$0.calls"
echo ok
`), 0700); err != nil {
				t.Fatal(err)
			}
			server := httptest.NewServer(s.routes())
			defer server.Close()
			res, err := http.Get(server.URL + "/ready")
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != 200 {
				t.Fatal(res.Status)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			connect := func(opts *mcp.ClientOptions) *mcp.ClientSession {
				t.Helper()
				client := mcp.NewClient(implementation, opts)
				sess, err := client.Connect(ctx, &mcp.StreamableClientTransport{
					Endpoint: server.URL + "/aliyun/mcp", HTTPClient: &http.Client{Transport: bearerTransport(s.bearer)},
					DisableStandaloneSSE: true,
				}, &mcp.ClientSessionOptions{ProtocolVersion: "2025-11-25"})
				if err != nil {
					t.Fatal(err)
				}
				return sess
			}
			paramsCall := &mcp.CallToolParams{Name: req.Params.Name, Arguments: args, Meta: req.Params.Meta}
			if tc.name == "confirmed" {
				unsupported := connect(nil)
				result, err := unsupported.CallTool(ctx, paramsCall)
				unsupported.Close()
				if (err == nil && !result.IsError) || hits.Load() != 0 {
					t.Fatal("missing elicitation capability did not block a write")
				}
			}
			var forms atomic.Int32
			sess := connect(&mcp.ClientOptions{
				ElicitationHandler: func(_ context.Context, r *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
					forms.Add(1)
					return formResult(t, r.Params, tc.approve), nil
				},
			})
			defer sess.Close()
			call := func() bool {
				result, err := sess.CallTool(ctx, paramsCall)
				if !tc.execute && (err != nil || !result.IsError || len(result.Content) != 1 || result.Content[0].(*mcp.TextContent).Text != "本人已拒绝，未执行。") {
					t.Fatalf("decline must be a definitive tool result: %+v, %v", result, err)
				}
				return err == nil && !result.IsError
			}
			if call() != tc.execute || hits.Load() != tc.claims || forms.Load() != tc.forms {
				t.Fatalf("unexpected decision, %d forms and %d claims", forms.Load(), hits.Load())
			}
			if tc.execute && tc.claims > 0 && call() {
				t.Error("claim replay succeeded")
			}
			result, _ := os.ReadFile(s.cli + ".calls")
			if tc.execute && string(result) != "ran\n" || !tc.execute && len(result) != 0 {
				t.Fatalf("calls=%q", result)
			}
		})
	}
}

func TestDelegationRejectedBeforeDelivery(t *testing.T) {
	s, _, sent, _ := fixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	op := object{"action": "DeleteInstance", "region": "cn-hangzhou", "product": "ecs"}
	client, req, hits := delegatedRequest(t, op, op, "write", true)
	deny := func() {
		t.Helper()
		if _, err := s.call(ctx, req); err == nil || len(sent) > 0 || hits.Load() > 0 {
			t.Fatal("unverified operation reached a sender or executor")
		}
	}
	deny() // A legacy listener must never dispatch an A2A envelope.
	s.infra = client
	delete(s.users, "alice")
	deny()
	s.users["alice"] = true
	req.Params.Arguments = json.RawMessage(`{"action":"DeleteInstance","region":"cn-shanghai","product":"ecs"}`)
	deny()
	req.Params.Meta = mcp.Meta{"identity_id": "alice", "yes": true}
	deny()
	s.infra, req, hits = delegatedRequest(t, op, object{"action": "DeleteInstance"}, "write", true)
	deny()
	modify := object{"action": "ModifyInstanceAttribute", "region": "cn-hangzhou", "product": "ecs"}
	args := object{"action": "ModifyInstanceAttribute", "region": "cn-hangzhou", "product": "ecs", "parameters": object{"Password": "should never appear"}}
	s.infra, req, hits = delegatedRequest(t, args, modify, "write", true)
	deny()
	args["action"] = "DeleteInstance"
	for _, key := range []string{"Product", "Action", "Region", "RegionId", "X-Acs-Action", "Cli-Input-Json", "Retry-Count", "Config-Path", "--endpoint", "UnknownField"} {
		args["parameters"] = object{key: "override"}
		s.infra, req, hits = delegatedRequest(t, args, op, "write", true)
		deny()
	}
	s.infra, req, hits = delegatedRequest(t, op, op, "read", true)
	deny()
}

func TestManagedScopeValidation(t *testing.T) {
	ak := map[string]string{"action": "DeleteInstance", "product": "ecs", "region": "cn-hangzhou"}
	oa := map[string]string{"action": "Change"}
	for _, tc := range []struct {
		mode, tool, effect string
		bindings           map[string]string
		ok                 bool
	}{
		{"ak", "call_api", "write", ak, true},
		{"ak", "call_api", "read", ak, false},
		{"ak", "call_api", "write", oa, false},
		{"ak", "call_api", "write", map[string]string{"action": "MissingAPI", "product": "ecs", "region": "cn-hangzhou"}, false},
		{"ak", "call_tool", "write", ak, false},
		{"oauth", "call_api", "write", oa, false},
		{"oauth", "call_tool", "write", ak, false},
		{"oauth", "call_tool", "write", oa, true},
		{"oauth", "call_tool", "read", oa, false},
		{"oauth", "call_tool", "read", map[string]string{"action": "List"}, true},
		{"ak", "*", "managed", map[string]string{}, false},
		{"oauth", "*", "managed", map[string]string{}, true},
		{"oauth", "*", "managed", nil, false},
		{"oauth", "call_tool", "managed", oa, false},
	} {
		scope := confirmclient.Scope{Tool: tc.tool, Effect: tc.effect, Bindings: tc.bindings}
		if tc.effect == "managed" {
			scope.SkillID, scope.Resource = "*", "*"
		}
		s := &service{mode: tc.mode, infra: &confirmclient.Client{Config: confirmclient.Config{Scopes: []confirmclient.Scope{scope}}}, oauth: &oauthConfig{reads: map[string]bool{"List": true}}}
		if err := s.validateScopes(); (err == nil) != tc.ok {
			t.Errorf("scope %+v in %s: %v", scope, tc.mode, err)
		}
	}
}

func TestDelegatedOAuth(t *testing.T) {
	s, _, sent, _ := fixture(t)
	s.mode = "oauth"
	s.feishu = nil
	target := mcp.NewServer(implementation, nil)
	var executed atomic.Int32
	target.AddTool(&mcp.Tool{Name: "Change", InputSchema: object{"type": "object"}}, func(ctx context.Context, r *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		if r.Params.Meta[confirmclient.MetaKey] != nil || r.Params.Meta["identity_id"] != nil {
			t.Error("leaked delegation context")
		}
		executed.Add(1)
		return textResult("ok"), nil
	})
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return target }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer existing-user-token" {
			t.Error("wrong upstream token")
		}
		h.ServeHTTP(w, r)
	}))
	defer upstream.Close()
	s.oauth = &oauthConfig{clientID: "app", upstream: upstream.URL}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	key := "session:" + digest("app\x00"+s.oauth.upstream+"\x00tenant\x00alice\x00user_id\x00alice")
	if err := s.db.Set(ctx, key, s.encrypt(key, "existing-user-token"), time.Minute).Err(); err != nil {
		t.Fatal(err)
	}
	op := object{"action": "Change"}
	for _, approve := range []bool{false, true} {
		client, req, hits := delegatedRequest(t, op, op, "write", approve)
		s.infra = client
		// Never trust a client-supplied recipient when selecting the signed user's session.
		req.Params.Meta["feishu_user_id"] = "other"
		session := testElicitor(func(_ context.Context, p *mcp.ElicitParams) (*mcp.ElicitResult, error) {
			return formResult(t, p, approve), nil
		})
		result, err := s.call(confirmclient.WithSession(ctx, session), req)
		if (err == nil && result != nil && !result.IsError) != approve || len(sent) != 0 || hits.Load() != executed.Load() || (executed.Load() == 1) != approve {
			t.Fatalf("unexpected OAuth dispatch (exchanges=%d, executions=%d, err=%v)", hits.Load(), executed.Load(), err)
		}
	}
}

func TestManagedOAuthPolicy(t *testing.T) {
	for _, tc := range []struct {
		name, tool              string
		args                    object
		approve, claim, success bool
		forms, claims, calls    int32
	}{
		{"discovery", "list_tools", object{}, false, false, true, 0, 0, 0},
		{"safe tool", "call_tool", object{"action": "Read"}, false, false, true, 0, 0, 1},
		{"other tool", "call_tool", object{"action": "Change"}, true, true, true, 1, 1, 1},
		{"declined", "call_tool", object{"action": "Change"}, false, false, false, 1, 0, 0},
		{"claim rejected", "call_tool", object{"action": "Change"}, true, false, false, 1, 1, 0},
		{"case mismatch", "call_tool", object{"action": "read"}, false, false, false, 1, 0, 0},
		{"sensitive field", "call_tool", object{"action": "Change", "parameters": object{"Password": "private"}}, true, true, false, 0, 0, 0},
		{"ambiguous action", "call_tool", object{"Action": "Change", "action": "Read"}, true, true, false, 0, 0, 0},
		{"operation during discovery", "list_tools", object{"action": "Change"}, true, true, false, 0, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			configureTestOAuth(t)
			t.Setenv("MCP_ALLOWED_USERS", "alice")
			_, req, hits := signedToolRequest(t, tc.tool, tc.args, nil, "managed", tc.claim, "alice", "tenant")
			s := serviceFromEnv()
			defer s.db.Close()
			var calls, forms atomic.Int32
			target := mcp.NewServer(implementation, nil)
			for _, name := range []string{"Read", "Change"} {
				target.AddTool(&mcp.Tool{Name: name, InputSchema: object{"type": "object"}}, func(_ context.Context, r *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
					if r.Params.Name != tc.args["action"] || r.Params.Meta[confirmclient.MetaKey] != nil || r.Params.Meta["identity_id"] != nil {
						t.Error("wrong target or leaked delegation")
					}
					calls.Add(1)
					return textResult("ok"), nil
				})
			}
			h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return target }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer existing-user-token" {
					t.Error("not using the signed user's RAM grant")
				}
				h.ServeHTTP(w, r)
			}))
			defer upstream.Close()
			s.oauth.upstream = upstream.URL
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			key := s.prefix + "session:" + digest("app\x00"+s.oauth.upstream+"\x00tenant\x00alice\x00user_id\x00alice")
			if err := s.db.Set(ctx, key, s.encrypt(key, "existing-user-token"), time.Minute).Err(); err != nil {
				t.Fatal(err)
			}
			server := httptest.NewServer(s.routes())
			defer server.Close()
			client := mcp.NewClient(implementation, &mcp.ClientOptions{ElicitationHandler: func(_ context.Context, r *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
				forms.Add(1)
				return formResult(t, r.Params, tc.approve), nil
			}})
			session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: server.URL + "/aliyun/mcp", HTTPClient: &http.Client{Transport: bearerTransport(s.bearer)}, DisableStandaloneSSE: true}, &mcp.ClientSessionOptions{ProtocolVersion: "2025-11-25"})
			if err != nil {
				t.Fatal(err)
			}
			defer session.Close()
			list, err := session.ListTools(ctx, nil)
			if err != nil || len(list.Tools) != 2 || list.Tools[0].Name != "call_tool" || list.Tools[1].Name != "list_tools" {
				t.Fatalf("unexpected tools %v, %v", list, err)
			}
			req.Params.Meta["feishu_user_id"] = "mallory"
			result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: tc.tool, Arguments: tc.args, Meta: req.Params.Meta})
			if (err == nil && result != nil && !result.IsError) != tc.success || forms.Load() != tc.forms || hits.Load() != tc.claims || calls.Load() != tc.calls {
				t.Fatalf("forms=%d claims=%d calls=%d err=%v", forms.Load(), hits.Load(), calls.Load(), err)
			}
			if tc.name == "discovery" && !strings.Contains(result.Content[0].(*mcp.TextContent).Text, "Change") {
				t.Fatal("upstream tool discovery failed")
			}
		})
	}
}
