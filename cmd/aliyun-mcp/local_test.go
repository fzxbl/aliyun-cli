package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestLocalMCP runs the production handler with either a local CLI double
// or local OAuth and MCP servers for the cross-repository harness.
func TestLocalMCP(t *testing.T) {
	port, cli, oauth := os.Getenv("ALIYUN_TEST_PORT"), os.Getenv("ALIYUN_TEST_CLI"), os.Getenv("ALIYUN_TEST_OAUTH")
	if port == "" && cli == "" && oauth == "" {
		return
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		t.Fatal("need ALIYUN_TEST_PORT")
	}
	var s *service
	switch {
	case oauth == "1" && cli == "":
		s = localOAuthService(t)
	case oauth == "" && filepath.IsAbs(cli):
		s = serviceFromEnv()
		if s.mode != "ak" || s.infra == nil {
			t.Fatal("managed AK mode required")
		}
		s.cli = cli
	default:
		t.Fatal("set either ALIYUN_TEST_OAUTH=1 or an absolute ALIYUN_TEST_CLI")
	}
	t.Fatal(http.ListenAndServe("127.0.0.1:"+port, s.routes()))
}

func localOAuthService(t *testing.T) *service {
	t.Helper()
	configureTestOAuth(t)
	s := serviceFromEnv()
	t.Cleanup(func() { s.db.Close() })
	if s.infra == nil {
		t.Fatal("managed OAuth mode required")
	}
	u, err := url.Parse(s.infra.URL)
	if err != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.Port() == "" {
		t.Fatal("expected a loopback runtime on http://127.0.0.1:<port>")
	}

	// Keep the real authorization URL for the entry Agent's allowlist. The
	// harness simulates the browser redirect locally using the card's state.
	token := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.PostFormValue("grant_type") != "authorization_code" ||
			r.PostFormValue("code") != "local-oauth-code" || len(r.PostFormValue("code_verifier")) != 43 ||
			r.PostFormValue("client_id") != s.oauth.clientID || r.PostFormValue("redirect_uri") != s.oauth.redirect {
			http.Error(w, "invalid test grant", 400)
			return
		}
		fmt.Fprint(w, `{"access_token":"local-user-token","expires_in":600}`)
	}))
	t.Cleanup(token.Close)
	s.oauth.endpoint = token.URL

	target := mcp.NewServer(implementation, nil)
	for _, name := range []string{"Read", "Change"} {
		target.AddTool(&mcp.Tool{Name: name, InputSchema: object{"type": "object"}}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return textResult("aliyun-oauth-ok"), nil
		})
	}
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return target }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer local-user-token" {
			http.Error(w, "missing test grant", 401)
			return
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(upstream.Close)
	s.oauth.upstream = upstream.URL
	return s
}
