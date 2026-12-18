package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/fzxbl/mcp-toolify/confirmclient"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func configureTestOAuth(t *testing.T) *miniredis.Miniredis {
	t.Helper()
	db := miniredis.RunT(t)
	db.RequireAuth("redis-test")
	for k, v := range map[string]string{
		"ALIYUN_MODE": "oauth", "ALIYUN_OAUTH_SAFE_TOOLS": "Read",
		"ALIBABA_CLOUD_ACCESS_KEY_ID": "", "ALIBABA_CLOUD_ACCESS_KEY_SECRET": "",
		"FEISHU_APP_ID": "", "FEISHU_APP_SECRET": "", "FEISHU_CARD_ENCRYPT_KEY": "",
		"REDIS_ADDR": db.Addr(), "REDIS_USERNAME": "", "REDIS_PASSWORD": "redis-test",
		"ALIYUN_OAUTH_CLIENT_ID": "app", "ALIYUN_OAUTH_CLIENT_SECRET": "",
		"ALIYUN_SESSION_KEY":        base64.StdEncoding.EncodeToString(make([]byte, 32)),
		"ALIYUN_MCP_UPSTREAM":       "https://openapi-mcp.cn-hangzhou.aliyuncs.com/test",
		"ALIYUN_OAUTH_REDIRECT_URI": "https://example.com/aliyun/oauth/callback",
	} {
		t.Setenv(k, v)
	}
	return db
}

func TestManagedOAuthLogin(t *testing.T) {
	for _, effect := range []string{"write", "managed"} {
		t.Run(effect, func(t *testing.T) { checkOAuthLogin(t, effect) })
	}
}

func checkOAuthLogin(t *testing.T, effect string) {
	for _, outcome := range []string{"authorized", "declined", "button only", "browser denial", "failed exchange", "callback before decline", "delivery failed", "canceled", "missing user_id"} {
		t.Run(outcome, func(t *testing.T) {
			t.Setenv("MCP_ALLOWED_USERS", "alice,ou_alice")
			db := configureTestOAuth(t)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			created := make(chan string, 1)
			respond := make(chan struct{})
			var forms, exchanged atomic.Int32
			session := testElicitor(func(ctx context.Context, p *mcp.ElicitParams) (*mcp.ElicitResult, error) {
				if p.Mode == "form" {
					forms.Add(1)
					return formResult(t, p, false), nil
				}
				if p.Mode != "url" || p.ElicitationID == "" || p.RequestedSchema != nil {
					t.Error("invalid managed login request")
				}
				created <- p.URL
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-respond:
				}
				switch outcome {
				case "declined", "callback before decline":
					return &mcp.ElicitResult{Action: "decline"}, nil
				case "delivery failed":
					return nil, fmt.Errorf("could not deliver %s", p.URL)
				}
				return &mcp.ElicitResult{Action: "accept"}, nil
			})
			op := object{"action": "Change"}
			user := "alice"
			if outcome == "missing user_id" {
				user = ""
			}
			// Decline the separate operation approval, even after a successful login.
			_, req, confirmations := delegatedUserRequest(t, op, op, effect, false, user, "tenant")
			req.Params.Meta["feishu_user_id"] = "alice"
			s, replica := serviceFromEnv(), serviceFromEnv()
			defer s.db.Close()
			defer replica.db.Close()
			router := replica.routes()
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, httptest.NewRequest("POST", "/aliyun/feishu/callback", nil))
			if s.feishu != nil || rec.Code != 404 || !strings.HasPrefix(s.prefix, "aliyun:mcp:a2a:") {
				t.Fatal("legacy delivery still enabled")
			}
			challenge := make(chan string, 1)
			token := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				exchanged.Add(1)
				if r.FormValue("code") != "private-code" || digest(r.FormValue("code_verifier")) != <-challenge {
					t.Error("invalid PKCE exchange")
				}
				if outcome == "failed exchange" {
					w.WriteHeader(403)
					return
				}
				fmt.Fprint(w, `{"access_token":"private-token","expires_in":120}`)
			}))
			defer token.Close()
			s.oauth.endpoint, s.oauth.upstream = token.URL, "http://127.0.0.1:0"
			type callResult struct {
				result *mcp.CallToolResult
				err    error
			}
			done := make(chan callResult, 1)
			go func() {
				result, err := s.call(confirmclient.WithSession(ctx, session), req)
				done <- callResult{result, err}
			}()
			if outcome == "missing user_id" {
				if res := <-done; res.err == nil || len(created) != 0 || len(db.Keys()) != 0 {
					t.Fatal("unsigned user_id used")
				}
				return
			}
			var link string
			select {
			case link = <-created:
			case <-ctx.Done():
				t.Fatal("no login card")
			}
			u, err := url.Parse(link)
			if err != nil || u.Scheme != "https" || u.Host != "signin.aliyun.com" || u.Path != "/oauth2/v1/auth" || u.Query().Get("code_challenge_method") != "S256" {
				t.Fatal("unexpected login URL")
			}
			challenge <- u.Query().Get("code_challenge")
			callback := func(query string) int {
				w := httptest.NewRecorder()
				router.ServeHTTP(w, httptest.NewRequest("GET", "/aliyun/oauth/callback?state="+u.Query().Get("state")+"&"+query, nil))
				return w.Code
			}
			switch outcome {
			case "declined", "button only", "canceled", "delivery failed":
			case "browser denial":
				if callback("error=access_denied") != 200 {
					t.Fatal("browser refusal failed")
				}
			default:
				if callback("code=private-code") != 200 || callback("code=replayed") == 200 {
					t.Fatal("OAuth callback must be single-use")
				}
			}
			// A browser callback may arrive on another replica before the URL
			// elicitation returns. Neither event alone permits token exchange.
			if exchanged.Load() != 0 {
				t.Fatal("browser callback alone triggered exchange")
			}
			if outcome == "canceled" {
				cancel()
			}
			close(respond)
			if outcome == "button only" {
				select {
				case <-done:
					t.Fatal("URL acceptance alone must wait for a browser callback")
				case <-time.After(450 * time.Millisecond):
					cancel()
				}
			}
			res := <-done
			if callback("code=late") == 200 || strings.Contains(fmt.Sprint(res.err, res.result), "signin.aliyun.com") {
				t.Fatal("login link leaked or late callback accepted")
			}
			declined := res.err == nil && res.result != nil && res.result.IsError
			if declined != (outcome == "authorized" || outcome == "declined" || outcome == "callback before decline") || (!declined && res.err == nil) {
				t.Fatal("unexpected login decision")
			}
			if outcome == "authorized" {
				if exchanged.Load() != 1 || forms.Load() != 1 || confirmations.Load() != 0 || len(db.Keys()) != 1 {
					t.Fatal("login must precede separate operation consent")
				}
				key := db.Keys()[0]
				if value, _ := db.Get(key); strings.Contains(value, "private") || !strings.HasPrefix(key, s.prefix+"session:") {
					t.Fatal("insecure session cache")
				}
				// The same user_id in another tenant must not reuse this grant.
				newLogin := false
				reject := testElicitor(func(_ context.Context, p *mcp.ElicitParams) (*mcp.ElicitResult, error) {
					newLogin = p.Mode == "url"
					return &mcp.ElicitResult{Action: "decline"}, nil
				})
				other, otherReq, hits := delegatedUserRequest(t, op, op, effect, false, "alice", "other")
				s.infra = other
				result, err := s.call(confirmclient.WithSession(ctx, reject), otherReq)
				if err != nil || !result.IsError || hits.Load() != 0 || !newLogin {
					t.Fatal("tenant cache isolation failed")
				}
				return
			}
			if len(db.Keys()) != 0 || confirmations.Load() != 0 || forms.Load() != 0 {
				t.Fatal("unverified grant cached or forwarded")
			}
			if (exchanged.Load() > 0) != (outcome == "failed exchange") {
				t.Fatalf("unexpected token exchanges %d", exchanged.Load())
			}
		})
	}
}
