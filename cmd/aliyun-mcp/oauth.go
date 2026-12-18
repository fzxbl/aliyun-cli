package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/fzxbl/mcp-toolify/confirmclient"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/redis/go-redis/v9"
)

// RAM OAuth 2.1, authorization code with S256 PKCE. Only the waiting
// goroutine holds the verifier. Any replica can receive the browser redirect.
type oauthConfig struct {
	clientID, secret, redirect, upstream, endpoint string
	reads                                          map[string]bool
	http                                           *http.Client
}

func (s *service) initOAuth() {
	key, err := base64.StdEncoding.DecodeString(required("ALIYUN_SESSION_KEY"))
	if err != nil || len(key) != 32 {
		log.Fatal("expected a base64 encoded 32 byte session key")
	}
	block, _ := aes.NewCipher(key)
	s.seal, _ = cipher.NewGCM(block)
	c := &oauthConfig{clientID: required("ALIYUN_OAUTH_CLIENT_ID"), secret: os.Getenv("ALIYUN_OAUTH_CLIENT_SECRET"), redirect: required("ALIYUN_OAUTH_REDIRECT_URI"), upstream: required("ALIYUN_MCP_UPSTREAM"), endpoint: "https://oauth.aliyun.com/v1/token", reads: map[string]bool{}, http: &http.Client{Timeout: 20 * time.Second, CheckRedirect: noRedirect}}
	u, err := url.Parse(c.redirect)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "/aliyun/oauth/callback" || u.RawQuery != "" || u.Fragment != "" {
		log.Fatal("invalid OAuth redirect")
	}
	u, err = url.Parse(c.upstream)
	if err != nil || u.Scheme != "https" || u.Host != "openapi-mcp.cn-hangzhou.aliyuncs.com" || u.User != nil || u.Path == "" || u.Fragment != "" {
		log.Fatal("expected an official CN Streamable HTTP MCP endpoint")
	}
	for _, name := range strings.Split(os.Getenv("ALIYUN_OAUTH_SAFE_TOOLS"), ",") {
		if name = strings.TrimSpace(name); toolName.MatchString(name) {
			c.reads[name] = true
		}
	}
	s.oauth = c
}
func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
func digest(v string) string {
	h := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(h[:])
}
func (s *service) encrypt(k, v string) string {
	nonce := make([]byte, s.seal.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		panic("random source unavailable")
	}
	return base64.RawURLEncoding.EncodeToString(s.seal.Seal(nonce, nonce, []byte(v), []byte(k)))
}
func (s *service) decrypt(k, v string) (string, error) {
	data, err := base64.RawURLEncoding.DecodeString(v)
	n := s.seal.NonceSize()
	if err != nil || len(data) < n {
		return "", errors.New("invalid encrypted state")
	}
	b, err := s.seal.Open(nil, data[:n], data[n:], []byte(k))
	return string(b), err
}

func (s *service) oauthCallback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	q := r.URL.Query()
	state := q.Get("state")
	code := q.Get("code")
	if len(state) != 43 || len(code) > 4096 || (code == "" && q.Get("error") == "") {
		http.Error(w, "invalid callback", 400)
		return
	}
	k := s.prefix + "pending:" + state
	owner, err := s.db.Get(r.Context(), k).Result()
	if _, ok := s.pendingCaller(owner, "L"); err != nil || !ok {
		http.Error(w, "invalid or expired login", 400)
		return
	}
	result := "rejected"
	if code != "" && q.Get("error") == "" {
		result = "code:" + s.encrypt(k, code)
	}
	n, err := decide.Run(r.Context(), s.db, []string{k}, owner, result).Int()
	if err != nil || n != 1 {
		http.Error(w, "login no longer pending", 409)
		return
	}
	if result == "rejected" {
		fmt.Fprint(w, "已取消阿里云授权。")
		return
	}
	fmt.Fprint(w, "已收到阿里云授权回调，正在验证。请返回飞书查看调用结果。")
}

var unlock = redis.NewScript(`if redis.call('GET',KEYS[1]) == ARGV[1] then return redis.call('DEL',KEYS[1]) end return 0`)

// Only the browser redirect can supply an authorization code. A decision
// from the entry Agent may stop the wait, never authorize a cloud request.
func (s *service) awaitCode(ctx context.Context, caller cardIdentity, d *confirmclient.Delegation, state, loginURL string) (string, *confirmclient.Login, error) {
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	var login *confirmclient.Login
	result, err := s.wait(ctx, state, "L", caller, func() error {
		if d == nil {
			msg := card("阿里云 RAM 授权", "仅在本人发起时登录，请勿转发。授权官方 MCP 服务后自动继续原调用。5 分钟内有效。",
				object{"tag": "button", "type": "primary", "text": plain("前往阿里云授权"), "url": loginURL}, decisionButton(state, "cancel", "拒绝授权", "danger"))
			return s.sendCard(ctx, caller, msg)
		}
		var err error
		login, err = d.BeginLogin(ctx, "aliyun", loginURL)
		if err != nil {
			return errors.New("cannot deliver RAM authorization")
		}
		go func() { stop(login.Wait(ctx)) }()
		return nil
	})
	if cause := context.Cause(ctx); cause != nil {
		if errors.Is(cause, confirmclient.ErrDeclined) {
			return "", login, confirmclient.ErrDeclined
		}
		return "", login, errors.New("authorization timed out or canceled")
	}
	return result, login, err
}

func (s *service) accessToken(parent context.Context, caller cardIdentity, d *confirmclient.Delegation) (string, error) {
	if (s.infra == nil) != (d == nil) || !s.validCaller(caller) {
		return "", errors.New("trusted Feishu recipient required")
	}
	id := caller.Requester + "\x00" + caller.IdentityType + "\x00" + caller.Recipient
	if d != nil {
		id = d.TenantKey() + "\x00" + id
	}
	ctx, cancel := context.WithTimeout(parent, waitLimit)
	defer cancel()
	c := s.oauth
	key := s.prefix + "session:" + digest(c.clientID+"\x00"+c.upstream+"\x00"+id)
	if v, err := s.db.Get(ctx, key).Result(); err == nil {
		return s.decrypt(key, v)
	} else if err != redis.Nil {
		return "", errors.New("session store unavailable")
	}
	state, verifier := randomID(), randomID()
	lock := key + ":lock"
	if ok, err := s.db.SetNX(ctx, lock, state, waitLimit+10*time.Second).Result(); err != nil || !ok {
		return "", errors.New("login busy or unavailable")
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		unlock.Run(cleanup, s.db, []string{lock}, state)
	}()
	if v, err := s.db.Get(ctx, key).Result(); err == nil {
		return s.decrypt(key, v)
	} else if err != redis.Nil {
		return "", errors.New("session store unavailable")
	}
	q := url.Values{"client_id": {c.clientID}, "redirect_uri": {c.redirect}, "response_type": {"code"}, "scope": {"/acs/mcp-server"}, "state": {state}, "code_challenge": {digest(verifier)}, "code_challenge_method": {"S256"}}
	result, login, err := s.awaitCode(ctx, caller, d, state, "https://signin.aliyun.com/oauth2/v1/auth?"+q.Encode())
	if errors.Is(err, confirmclient.ErrDeclined) {
		return "", err
	}
	defer func() {
		if login != nil {
			cleanup, stop := context.WithTimeout(context.Background(), 2*time.Second)
			defer stop()
			_ = login.Finish(cleanup, false)
		}
	}()
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(result, "code:") {
		return "", errors.New("RAM authorization rejected")
	}
	code, err := s.decrypt(s.prefix+"pending:"+state, strings.TrimPrefix(result, "code:"))
	if err != nil {
		return "", errors.New("invalid login response")
	}
	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {c.clientID}, "redirect_uri": {c.redirect}, "code_verifier": {verifier}, "code": {code}}
	if c.secret != "" {
		form.Set("client_secret", c.secret)
	}
	req, err := http.NewRequestWithContext(ctx, "POST", c.endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", errors.New("invalid token endpoint")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.http.Do(req)
	if err != nil {
		return "", errors.New("OAuth endpoint unavailable")
	}
	defer resp.Body.Close()
	var grant struct {
		Token string `json:"access_token"`
		TTL   int64  `json:"expires_in"`
	}
	if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&grant) != nil || grant.Token == "" || grant.TTL <= 60 || grant.TTL > 31536000 {
		return "", errors.New("RAM authorization failed")
	}
	if login != nil {
		// A refusal may have won while the token endpoint was responding.
		err = login.Finish(ctx, true)
		if err == nil || errors.Is(err, confirmclient.ErrDeclined) {
			login = nil
		}
		if err != nil {
			return "", err
		}
	}
	if err := s.db.Set(ctx, key, s.encrypt(key, grant.Token), time.Duration(grant.TTL-60)*time.Second).Err(); err != nil {
		return "", errors.New("cannot store RAM session")
	}
	return grant.Token, nil
}

type bearerTransport string

func (t bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	req := r.Clone(r.Context())
	req.Header.Set("Authorization", "Bearer "+string(t))
	return http.DefaultTransport.RoundTrip(req)
}
func (s *service) upstream(ctx context.Context, token string, in invocation, list bool) (*mcp.CallToolResult, error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	client := mcp.NewClient(implementation, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: s.oauth.upstream, HTTPClient: &http.Client{Transport: bearerTransport(token), CheckRedirect: noRedirect, Timeout: 90 * time.Second}, MaxRetries: -1, DisableStandaloneSSE: true}, nil)
	if err != nil {
		return nil, errors.New("cannot connect to official MCP server")
	}
	defer session.Close()
	if list {
		var tools []*mcp.Tool
		for tool, err := range session.Tools(ctx, nil) {
			if err != nil {
				return nil, errors.New("tool discovery failed")
			}
			tools = append(tools, tool)
		}
		b, err := json.Marshal(tools)
		return textResult(string(b)), err
	}
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: in.Action, Arguments: in.Parameters})
	if err != nil {
		return nil, errors.New("upstream tool failed; verify outcome before retrying")
	}
	return result, nil
}
