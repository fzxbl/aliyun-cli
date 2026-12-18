package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/redis/go-redis/v9"
)

type message struct {
	Elements []struct {
		Actions []struct {
			Value feishuActionValue
			URL   string
		}
	}
}

func fixture(t *testing.T) (*service, *service, chan message, *miniredis.Miniredis) {
	t.Helper()
	db := miniredis.RunT(t)
	sent := make(chan message, 10)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "tenant_access_token") {
			fmt.Fprint(w, `{"tenant_access_token":"ok","expire":7200}`)
			return
		}
		var data map[string]string
		var msg message
		if json.NewDecoder(r.Body).Decode(&data) != nil || data["msg_type"] != "interactive" || data["receive_id"] != "ou_alice" || r.URL.Query().Get("receive_id_type") != "open_id" || strings.Contains(data["content"], "hidden-password") || json.Unmarshal([]byte(data["content"]), &msg) != nil {
			t.Error("invalid message")
		}
		sent <- msg
		fmt.Fprint(w, `{"code":0}`)
	}))
	t.Cleanup(server.Close)
	cli := t.TempDir() + "/aliyun"
	if err := os.WriteFile(cli, []byte("#!/bin/sh\ntest -z \"$FEISHU_APP_SECRET\" && test \"$ALIBABA_CLOUD_ACCESS_KEY_ID\" = fake-key || exit 1\necho \"$1 $2\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	replica := func() *service {
		r := redis.NewClient(&redis.Options{Addr: db.Addr()})
		t.Cleanup(func() { r.Close() })
		f := newFeishuClient("app", "secret")
		f.baseURL = server.URL
		block, _ := aes.NewCipher(make([]byte, 32))
		seal, _ := cipher.NewGCM(block)
		return &service{users: map[string]bool{"alice": true, "bob": true}, mode: "ak", db: r, feishu: f, cli: cli, ak: "fake-key", sk: "fake-secret", bearer: "trusted", encryptKey: "test-key", seal: seal}
	}
	return replica(), replica(), sent, db
}
func click(t *testing.T, s *service, id string, v feishuActionValue) string {
	t.Helper()
	body, _ := json.Marshal(object{"event": object{"operator": object{"open_id": id}, "action": object{"value": v}}})
	sum := sha256.Sum256([]byte(s.encryptKey))
	block, _ := aes.NewCipher(sum[:])
	pad := aes.BlockSize - len(body)%aes.BlockSize
	raw := append(body, bytes.Repeat([]byte{byte(pad)}, pad)...)
	iv := make([]byte, aes.BlockSize)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(raw, raw)
	body, _ = json.Marshal(object{"encrypt": base64.StdEncoding.EncodeToString(append(iv, raw...))})
	r := httptest.NewRequest("POST", "/aliyun/feishu/callback", strings.NewReader(string(body)))
	h := sha256.Sum256([]byte("123" + "nonce" + s.encryptKey + string(body)))
	r.Header.Set("X-Lark-Request-Timestamp", "123")
	r.Header.Set("X-Lark-Request-Nonce", "nonce")
	r.Header.Set("X-Lark-Signature", hex.EncodeToString(h[:]))
	w := httptest.NewRecorder()
	s.routes().ServeHTTP(w, r)
	return w.Body.String()
}
func receive(t *testing.T, ch chan message) message {
	t.Helper()
	select {
	case m := <-ch:
		return m
	case <-time.After(3 * time.Second):
		t.Fatal("missing card")
		return message{}
	}
}
func TestToolTitles(t *testing.T) {
	for mode, names := range map[string][]string{"ak": {"describe_api", "call_api"}, "oauth": {"list_tools", "call_tool"}} {
		t.Run(mode, func(t *testing.T) {
			s, _, _, _ := fixture(t)
			s.mode = mode
			server := httptest.NewServer(s.routes())
			defer server.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			client := mcp.NewClient(implementation, nil)
			sess, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: server.URL + "/aliyun/mcp", HTTPClient: &http.Client{Transport: bearerTransport("trusted")}, DisableStandaloneSSE: true}, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer sess.Close()
			result, err := sess.ListTools(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			titles := map[string]string{}
			for _, tool := range result.Tools {
				if !strings.Contains(tool.Title, "阿里云") || len([]rune(tool.Title)) > 40 || tool.Description == "" || tool.InputSchema == nil {
					t.Fatalf("incomplete tool %s: %q", tool.Name, tool.Title)
				}
				titles[tool.Name] = tool.Title
			}
			if len(titles) != 2 || titles[names[0]] == "" || titles[names[1]] == "" || titles[names[0]] == titles[names[1]] {
				t.Fatalf("unexpected titles: %v", titles)
			}
		})
	}
}

func TestAK(t *testing.T) {
	s, b, ch, _ := fixture(t)
	server := httptest.NewServer(s.routes())
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r, _ := http.Post(server.URL+"/aliyun/mcp", "application/json", nil)
	r.Body.Close()
	if r.StatusCode != 401 {
		t.Fatal("missing gateway check")
	}
	client := mcp.NewClient(implementation, nil)
	sess, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: server.URL + "/aliyun/mcp", HTTPClient: &http.Client{Transport: bearerTransport("trusted")}, DisableStandaloneSSE: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	call := func(id, action string) bool {
		result, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: "call_api", Meta: mcp.Meta{"identity_id": id, "feishu_open_id": "ou_" + id, "yes": true}, Arguments: object{"product": "ecs", "action": action, "region": "cn-hangzhou", "parameters": object{"Password": "hidden-password"}}})
		return err == nil && !result.IsError && strings.Contains(result.Content[0].(*mcp.TextContent).Text, "ecs "+action)
	}
	if call("", "DescribeInstances") || call("other", "DescribeInstances") || !call("bob", "DescribeInstances") {
		t.Fatal("requester or read gate")
	}
	for _, action := range []string{"DeleteInstance", "DescribeInstanceVncUrl"} {
		done := make(chan bool, 1)
		go func() { done <- call("alice", action) }()
		buttons := receive(t, ch).Elements[1].Actions
		approve, reject := buttons[0].Value, buttons[1].Value
		if approve.NS != "aliyun" || reject.NS != "aliyun" || approve.Token != reject.Token {
			t.Fatal("invalid routing")
		}
		delete(b.users, "alice")
		if strings.Contains(click(t, b, "ou_alice", approve), "已同意") {
			t.Fatal("revoked business identity approved")
		}
		b.users["alice"] = true
		if strings.Contains(click(t, b, "alice", approve), "已同意") {
			t.Fatal("wrong approver")
		}
		select {
		case <-done:
			t.Fatal("premature return")
		default:
		}
		want := action == "DeleteInstance"
		if want {
			click(t, b, "ou_alice", approve)
		} else {
			click(t, b, "ou_alice", reject)
		}
		if strings.Contains(click(t, b, "ou_alice", approve), "已同意") {
			t.Fatal("replay")
		}
		if <-done != want {
			t.Fatal("decision mismatch", action)
		}
	}
}
func TestOAuth(t *testing.T) {
	s, b, ch, db := fixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	challenges := make(chan string, 1)
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("code") != "private-code" || digest(r.FormValue("code_verifier")) != <-challenges {
			t.Error("bad exchange")
		}
		fmt.Fprint(w, `{"access_token":"private-token","expires_in":120}`)
	}))
	defer tokenServer.Close()
	s.mode = "oauth"
	s.oauth = &oauthConfig{clientID: "app", redirect: "https://example.com/aliyun/oauth/callback", http: tokenServer.Client(), endpoint: tokenServer.URL}
	b.mode = "oauth"
	b.oauth = s.oauth
	done := make(chan string, 1)
	go func() { v, _ := s.accessToken(ctx, cardIdentity{"alice", "ou_alice", "open_id"}, nil); done <- v }()
	login, _ := url.Parse(receive(t, ch).Elements[1].Actions[0].URL)
	q := login.Query()
	if q.Get("scope") != "/acs/mcp-server" || q.Get("code_challenge_method") != "S256" {
		t.Fatal("invalid login URL")
	}
	challenges <- q.Get("code_challenge")
	callback := func() int {
		r := httptest.NewRequest("GET", "/aliyun/oauth/callback?code=private-code&state="+q.Get("state"), nil)
		w := httptest.NewRecorder()
		b.routes().ServeHTTP(w, r)
		return w.Code
	}
	if callback() != 200 || callback() == 200 {
		t.Fatal("unexpected callback status")
	}
	if <-done != "private-token" {
		t.Fatal("exchange failed")
	}
	if v, err := b.accessToken(ctx, cardIdentity{"alice", "ou_alice", "open_id"}, nil); err != nil || v != "private-token" {
		t.Fatal("cross-replica cache")
	}
	for _, k := range db.Keys() {
		v, _ := db.Get(k)
		if strings.Contains(v, "private") {
			t.Fatal("plaintext secret")
		}
		if strings.Contains(k, "session:") {
			db.Set("session:"+digest("app\x00\x00bob\x00open_id\x00ou_bob"), v)
		}
	}
	if _, err := s.accessToken(ctx, cardIdentity{"bob", "ou_bob", "open_id"}, nil); err == nil {
		t.Fatal("copied grant accepted")
	}
	db.FastForward(61 * time.Second)
	go func() { v, _ := s.accessToken(ctx, cardIdentity{"alice", "ou_alice", "open_id"}, nil); done <- v }()
	msg := receive(t, ch)
	click(t, b, "ou_alice", msg.Elements[1].Actions[1].Value)
	if <-done != "" {
		t.Fatal("rejected login accepted")
	}
}
func TestTimeoutAndInputs(t *testing.T) {
	s, b, ch, _ := fixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if err := s.confirm(ctx, cardIdentity{"alice", "ou_alice", "open_id"}, invocation{}, ""); err == nil {
		t.Fatal("timeout approved")
	}
	if strings.Contains(click(t, b, "ou_alice", receive(t, ch).Elements[1].Actions[0].Value), "已同意") {
		t.Fatal("late decision")
	}
	for _, k := range []string{"Endpoint", "--yes", "AccessKeyId", "Data-FILE", "RegionId"} {
		if validCLI(invocation{Product: "ecs", Action: "DescribeInstances", Region: "cn-beijing", Parameters: object{k: "anything"}}) {
			t.Fatal(k)
		}
	}
}

func TestReadClassification(t *testing.T) {
	for _, test := range []struct {
		product, api string
		read         bool
	}{
		{"sts", "GetCallerIdentity", true}, {"ecs", "DescribeInstances", true}, {"vpc", "DescribeVpcs", true},
		{"kms", "GetSecretValue", false}, {"ecs", "DescribeInstanceVncUrl", false}, {"ecs", "DeleteInstance", false},
		{"cs", "DescribeClusterUserKubeconfig", false}, {"ecs", "DescribeUnknown", false},
	} {
		if got := safeRead(test.product, test.api); got != test.read {
			t.Errorf("%s/%s safeRead=%t", test.product, test.api, got)
		}
	}
}

func TestUpstreamIsolation(t *testing.T) {
	s, _, _, _ := fixture(t)
	target := mcp.NewServer(implementation, nil)
	target.AddTool(&mcp.Tool{Name: "Read", InputSchema: object{"type": "object"}}, func(ctx context.Context, r *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		if r.Params.Meta["identity_id"] != nil {
			t.Error("forwarded gateway identity")
		}
		return textResult("ok"), nil
	})
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return target }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer alice-token" {
			t.Error("incorrect upstream credentials")
		}
		h.ServeHTTP(w, r)
	}))
	defer upstream.Close()
	s.mode = "oauth"
	s.oauth = &oauthConfig{clientID: "app", upstream: upstream.URL, reads: map[string]bool{"Read": true}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	key := "session:" + digest("app\x00"+upstream.URL+"\x00alice\x00open_id\x00ou_alice")
	if err := s.db.Set(ctx, key, s.encrypt(key, "alice-token"), time.Minute).Err(); err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{"list_tools", "call_tool"} {
		req := &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: method, Meta: mcp.Meta{"identity_id": "alice", "feishu_open_id": "ou_alice"}, Arguments: json.RawMessage(`{"action":"Read"}`)}}
		r, err := s.call(ctx, req)
		if err != nil || r.IsError || len(r.Content) == 0 {
			t.Fatalf("%s failed: %v", method, err)
		}
	}
}

func TestRecipientTypes(t *testing.T) {
	s, _, _, _ := fixture(t)
	var payload feishuCallbackPayload
	if err := json.Unmarshal([]byte(`{"event":{"operator":{"open_id":"ou_alice","union_id":"on_alice","user_id":"alice"}}}`), &payload); err != nil {
		t.Fatal(err)
	}
	for kind, recipient := range map[string]string{"open_id": "ou_alice", "union_id": "on_alice", "user_id": "alice"} {
		s.feishu.identityType = kind
		if payload.operator(kind) != recipient {
			t.Fatal(kind)
		}
		if s.validCaller(cardIdentity{"alice", "", kind}) {
			t.Fatal("empty identity")
		}
		if !s.validCaller(cardIdentity{"alice", recipient, kind}) {
			t.Fatal("wrong allowlist principal")
		}
	}
}
