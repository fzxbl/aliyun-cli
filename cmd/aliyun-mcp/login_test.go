package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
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
	for _, outcome := range []string{"authorized", "declined", "button only", "browser denial", "failed exchange", "late refusal", "lost finish", "canceled", "missing user_id"} {
		t.Run(outcome, func(t *testing.T) {
			t.Setenv("MCP_ALLOWED_USERS", "alice,ou_alice")
			db := configureTestOAuth(t)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			type loginCard struct {
				ID, Kind, Provider, URL string
				ExpiresAt               time.Time
			}
			created := make(chan loginCard, 1)
			var completed, canceled, exchanged atomic.Int32
			entry := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				id := strings.TrimPrefix(r.URL.Path, "/v1/interactions/")
				state := "PENDING"
				switch {
				case r.Method == "POST" && r.URL.Path == "/v1/interactions":
					var card loginCard
					if json.NewDecoder(r.Body).Decode(&card) != nil || card.Kind != "login" || card.Provider != "aliyun" || card.ID == "" || !card.ExpiresAt.After(time.Now()) {
						t.Error("invalid managed login request")
					}
					id = card.ID
					created <- card
				case r.Method == "GET" && r.URL.Query().Get("waitSeconds") == "25":
					switch outcome {
					case "declined":
						state = "DECLINED"
					case "button only":
						state = "APPROVED"
					default:
						if outcome == "canceled" {
							cancel()
						}
						<-r.Context().Done()
						return
					}
				case r.Method == "POST" && strings.HasSuffix(id, "/finish"):
					id = strings.TrimSuffix(id, "/finish")
					var body struct{ Success *bool }
					if json.NewDecoder(r.Body).Decode(&body) != nil || body.Success == nil {
						t.Error("missing login outcome")
						return
					}
					state = "CANCELED"
					if *body.Success {
						completed.Add(1)
						state = "COMPLETED"
						if outcome == "late refusal" {
							state = "DECLINED"
						} else if outcome == "lost finish" {
							w.WriteHeader(503)
							return
						}
					} else {
						canceled.Add(1)
					}
				default:
					t.Error("unexpected login interaction")
				}
				json.NewEncoder(w).Encode(object{"id": id, "state": state})
			})
			op := object{"action": "Change"}
			user := "alice"
			if outcome == "missing user_id" {
				user = ""
			}
			// Decline the separate operation approval, even after a successful login.
			_, req, confirmations := delegatedUserRequest(t, op, op, "write", false, user, "tenant", entry)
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
				result, err := s.call(ctx, req)
				done <- callResult{result, err}
			}()
			if outcome == "missing user_id" {
				if res := <-done; res.err == nil || len(created) != 0 || len(db.Keys()) != 0 {
					t.Fatal("unsigned user_id used")
				}
				return
			}
			var card loginCard
			select {
			case card = <-created:
			case <-ctx.Done():
				t.Fatal("no login card")
			}
			u, err := url.Parse(card.URL)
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
			case "declined", "button only", "canceled":
			case "browser denial":
				if callback("error=access_denied") != 200 {
					t.Fatal("browser refusal failed")
				}
			default:
				if callback("code=private-code") != 200 || callback("code=replayed") == 200 {
					t.Fatal("OAuth callback must be single-use")
				}
			}
			res := <-done
			if callback("code=late") == 200 || strings.Contains(fmt.Sprint(res.err, res.result), "signin.aliyun.com") {
				t.Fatal("login link leaked or late callback accepted")
			}
			declined := res.err == nil && res.result != nil && res.result.IsError
			if declined != (outcome == "authorized" || outcome == "declined" || outcome == "late refusal") || (!declined && res.err == nil) {
				t.Fatal("unexpected login decision")
			}
			if outcome == "authorized" {
				if exchanged.Load() != 1 || completed.Load() != 1 || canceled.Load() != 0 || confirmations.Load() != 2 || len(db.Keys()) != 1 {
					t.Fatal("login must precede separate operation consent")
				}
				key := db.Keys()[0]
				if value, _ := db.Get(key); strings.Contains(value, "private") || !strings.HasPrefix(key, s.prefix+"session:") {
					t.Fatal("insecure session cache")
				}
				// The same user_id in another tenant must not reuse this grant.
				var newLogin atomic.Int32
				reject := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					newLogin.Add(1)
					w.WriteHeader(403)
				})
				other, otherReq, hits := delegatedUserRequest(t, op, op, "write", false, "alice", "other", reject)
				s.infra = other
				if _, err := s.call(ctx, otherReq); err == nil || hits.Load() != 0 || newLogin.Load() == 0 {
					t.Fatal("tenant cache isolation failed")
				}
				return
			}
			if len(db.Keys()) != 0 || confirmations.Load() != 0 {
				t.Fatal("unverified grant cached or forwarded")
			}
			if (exchanged.Load() > 0) != (outcome == "failed exchange" || outcome == "late refusal" || outcome == "lost finish") ||
				(completed.Load() > 0) != (outcome == "late refusal" || outcome == "lost finish") ||
				(canceled.Load() > 0) != (outcome != "declined" && outcome != "late refusal") {
				t.Fatalf("exchange=%d complete=%d cancel=%d", exchanged.Load(), completed.Load(), canceled.Load())
			}
		})
	}
}
