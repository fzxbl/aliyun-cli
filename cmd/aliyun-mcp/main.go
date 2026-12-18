package main

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/fzxbl/mcp-toolify/confirmclient"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/redis/go-redis/v9"
)

type service struct {
	infra                            *confirmclient.Client
	db                               *redis.Client
	feishu                           *feishuClient
	users                            map[string]bool
	prefix, mode, encryptKey, bearer string
	ak, sk, cli                      string
	oauth                            *oauthConfig
	seal                             cipher.AEAD
}

type invocation struct {
	Product    string `json:"product"`
	Action     string `json:"action"`
	Region     string `json:"region"`
	Parameters object `json:"parameters"`
}

func required(k string) string {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" || strings.HasPrefix(v, "REPLACE_ME") {
		log.Fatalf("%s missing", k)
	}
	return v
}

func serviceFromEnv() *service {
	s := &service{mode: required("ALIYUN_MODE"), bearer: required("ALIYUN_MCP_TOKEN"), users: map[string]bool{}, cli: "/usr/local/bin/aliyun"}
	var err error
	s.infra, err = confirmclient.FromEnv(s.bearer)
	if err != nil {
		log.Fatal(err)
	}
	// In managed mode only the entry Agent owns a Feishu application.
	if s.infra == nil {
		s.encryptKey = required("FEISHU_CARD_ENCRYPT_KEY")
		app := required("FEISHU_APP_ID")
		s.prefix = "aliyun:mcp:v1:" + app + ":"
		s.feishu = newFeishuClient(app, required("FEISHU_APP_SECRET"))
		s.feishu.identityType = strings.TrimSpace(os.Getenv("ALIYUN_FEISHU_IDENTITY_TYPE"))
		switch s.feishu.recipientType() {
		case "open_id", "user_id", "union_id":
		default:
			log.Fatal("invalid ALIYUN_FEISHU_IDENTITY_TYPE")
		}
	} else if s.mode == "oauth" {
		s.prefix = "aliyun:mcp:a2a:v1:" + digest(s.infra.Issuer+"\x00"+s.infra.AgentID+"\x00"+s.infra.Service) + ":"
	}
	if s.infra == nil || s.mode == "oauth" {
		s.db = redis.NewClient(&redis.Options{Addr: required("REDIS_ADDR"), Username: os.Getenv("REDIS_USERNAME"), Password: required("REDIS_PASSWORD"), ContextTimeoutEnabled: true})
	}
	for _, id := range strings.Split(required("MCP_ALLOWED_USERS"), ",") {
		if id = strings.TrimSpace(id); id != "" {
			s.users[id] = true
		}
	}
	if len(s.users) == 0 || len(s.bearer) < 32 {
		log.Fatal("empty allowlist or short gateway token")
	}
	switch s.mode {
	case "ak":
		if len(catalog()) == 0 {
			log.Fatal("missing CLI metadata")
		}
		s.ak = required("ALIBABA_CLOUD_ACCESS_KEY_ID")
		s.sk = required("ALIBABA_CLOUD_ACCESS_KEY_SECRET")
	case "oauth":
		if os.Getenv("ALIBABA_CLOUD_ACCESS_KEY_ID") != "" || os.Getenv("ALIBABA_CLOUD_ACCESS_KEY_SECRET") != "" {
			log.Fatal("remove static credentials before enabling OAuth")
		}
		s.initOAuth()
	default:
		log.Fatal("ALIYUN_MODE must be ak or oauth")
	}
	if err := s.validateScopes(); err != nil {
		log.Fatal(err)
	}
	return s
}

// Only the personal OAuth backend can resolve a signed operation at runtime.
// Shared AK deployments always require fixed, prevalidated operation scopes.
func (s *service) managedOAuth() bool {
	if s.mode != "oauth" || s.infra == nil || len(s.infra.Scopes) != 1 {
		return false
	}
	scope := s.infra.Scopes[0]
	return scope.Effect == "managed" && scope.Tool == "*" && scope.SkillID == "*" &&
		scope.Resource == "*" && scope.Bindings != nil && len(scope.Bindings) == 0
}

// A scope must be usable by this deployment. Check the same catalog and
// read-only policy at startup and again before calling the cloud.
func (s *service) validateScopes() error {
	if s.infra == nil || s.managedOAuth() {
		return nil
	}
	for i, scope := range s.infra.Scopes {
		if scope.Effect == "managed" {
			return errors.New("managed policy requires personal OAuth and a single wildcard scope with empty bindings")
		}
		b := scope.Bindings
		if (s.mode == "ak" && len(b) != 3) || (s.mode == "oauth" && len(b) != 1) {
			return fmt.Errorf("MCP_CONFIRM_CONFIG scope %d has invalid operation bindings", i)
		}
		read, _, err := s.classifyOperation(scope.Tool, invocation{Action: b["action"], Product: b["product"], Region: b["region"]})
		if err != nil {
			return fmt.Errorf("MCP_CONFIRM_CONFIG scope %d: %w", i, err)
		}
		if !read && scope.Effect != "write" {
			return fmt.Errorf("MCP_CONFIRM_CONFIG scope %d requires write approval", i)
		}
	}
	return nil
}

func (s *service) classifyOperation(tool string, in invocation) (bool, bool, error) {
	if s.mode == "ak" {
		if tool != "call_api" || !validCLI(in) || (s.infra != nil && !catalogParameters(in)) {
			return false, false, errors.New("expected supported product, PascalCase action, region and flat API parameters")
		}
		read, safe := classifyRead(in.Product, in.Action)
		return read, safe, nil
	}
	if tool == "list_tools" && (s.infra == nil || s.managedOAuth()) {
		return true, true, nil
	}
	if tool != "call_tool" || !toolName.MatchString(in.Action) || (s.infra != nil && (in.Product != "" || in.Region != "")) {
		return false, false, errors.New("invalid upstream tool")
	}
	read := s.oauth.reads[in.Action]
	return read, read, nil
}

func main() {
	s := serviceFromEnv()
	srv := http.Server{Addr: ":8889", Handler: s.routes(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: 90 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

var implementation = &mcp.Implementation{Name: "aliyun-cli", Version: "1.0.0"}

func (s *service) routes() http.Handler {
	opts := &mcp.ServerOptions{}
	if s.infra != nil {
		// 2025-11-25 supports server-initiated URL and form elicitation.
		opts.SupportedProtocolVersions = []string{"2025-11-25"}
	}
	srv := mcp.NewServer(implementation, opts)
	props := object{"action": object{"type": "string"}, "parameters": object{"type": "object"}}
	add := func(name, title, desc string, properties object, required []string) {
		srv.AddTool(&mcp.Tool{Name: name, Title: title, Description: desc, InputSchema: object{"type": "object", "properties": properties, "required": required, "additionalProperties": false}}, s.call)
	}
	if s.mode == "ak" {
		props["product"] = object{"type": "string", "enum": slices.Sorted(maps.Keys(catalog()))}
		props["region"] = object{"type": "string"}
		if s.infra == nil {
			add("describe_api", "按产品列出阿里云 API，或查看指定操作的参数，无需访问云资源", "List APIs for product, or describe one API by action without calling the cloud.", object{"product": props["product"], "action": props["action"]}, []string{"product"})
		}
		add("call_api", "调用阿里云 API 查询或变更资源，写入和敏感读取需审批", "Run an Alibaba Cloud API via Aliyun CLI with shared RAM credentials. Use PascalCase action and flat API parameters. Writes and sensitive reads require approval.", props, []string{"product", "action", "region"})
	} else {
		if s.infra == nil || s.managedOAuth() {
			add("list_tools", "列出已配置的阿里云官方 MCP 服务提供的工具", "List tools on the configured official Alibaba Cloud MCP server.", object{}, []string{})
		}
		add("call_tool", "按工具名和参数调用阿里云官方 MCP 工具", "Call a tool returned by list_tools. Set action to its exact name and parameters to its arguments.", props, []string{"action"})
	}
	m := http.NewServeMux()
	var handler http.Handler
	if s.infra != nil {
		handler = confirmclient.ManagedHTTP(srv, s.bearer)
	} else {
		handler = mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	}
	m.HandleFunc("/aliyun/mcp", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") != "" || (s.infra == nil && subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+s.bearer)) != 1) {
			http.Error(w, "unauthorized", 401)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		handler.ServeHTTP(w, r)
	})
	if s.infra == nil && s.feishu != nil {
		m.HandleFunc("POST /aliyun/feishu/callback", s.feishuCallback)
	}
	if s.mode == "oauth" {
		m.HandleFunc("GET /aliyun/oauth/callback", s.oauthCallback)
	}
	m.HandleFunc("GET /ready", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), time.Second)
		defer cancel()
		if s.db != nil && s.db.Ping(ctx).Err() != nil {
			http.Error(w, "unavailable", 503)
			return
		}
		w.WriteHeader(200)
	})
	return m
}

var toolName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

func textResult(text string) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}}
}

func declinedResult() *mcp.CallToolResult {
	result := textResult("本人已拒绝，未执行。")
	result.IsError = true
	return result
}

func (s *service) call(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	p := req.Params
	d, err := s.infra.Verify(p.Name, p.Arguments, p.Meta)
	if err != nil {
		return nil, err
	}
	args := p.Arguments
	id, _ := p.Meta["identity_id"].(string)
	purpose, _ := p.Meta["purpose"].(string)
	var caller cardIdentity
	if d != nil {
		if req.Session != nil {
			ctx = confirmclient.WithSession(ctx, req.Session)
		}
		args, id = d.Arguments(), d.IdentityID()
		caller = cardIdentity{Requester: id, Recipient: d.LocalUserID(), IdentityType: "user_id"}
		if d.IsManaged() {
			if !s.managedOAuth() || caller.Recipient == "" || caller.Recipient != id {
				return nil, errors.New("personal OAuth requires a signed local user")
			}
			if !validOAuthArguments(p.Name, args) {
				return nil, errors.New("invalid signed OAuth tool arguments")
			}
		}
		var stop context.CancelFunc
		ctx, stop = context.WithDeadline(ctx, d.Deadline())
		defer stop()
	} else {
		kind := s.feishu.recipientType()
		recipient, _ := p.Meta["feishu_"+kind].(string)
		caller = cardIdentity{Requester: id, Recipient: recipient, IdentityType: kind}
	}
	if !s.users[id] || id == "" {
		return nil, errors.New("trusted allowlisted identity required")
	}
	var in invocation
	if len(args) > 0 {
		dec := json.NewDecoder(bytes.NewReader(args))
		dec.UseNumber()
		dec.DisallowUnknownFields()
		if dec.Decode(&in) != nil || dec.Decode(new(any)) != io.EOF {
			return nil, errors.New("invalid arguments")
		}
	}
	if in.Parameters == nil {
		in.Parameters = object{}
	}
	if d != nil && !d.IsManaged() && (in.Action == "" || d.Binding("action") != in.Action ||
		s.mode == "ak" && (d.Binding("product") != in.Product || d.Binding("region") != in.Region)) {
		return nil, errors.New("delegation must bind the cloud operation")
	}
	if d == nil && s.mode == "ak" && p.Name == "describe_api" {
		return describe(in)
	}
	var token string
	read, safe, err := s.classifyOperation(p.Name, in)
	if err != nil {
		return nil, err
	}
	if d != nil && !d.IsManaged() && !d.IsWrite() && !read {
		return nil, errors.New("write delegation required for this action")
	}
	// Personal calls use the same exact safe-tool allowlist as direct OAuth.
	// An explicit legacy write grant still requires confirmation on every use.
	confirm := !safe || (d != nil && d.IsWrite())
	if d != nil && confirm {
		// The generic confirmation template shows every signed parameter. Block
		// values that the original cloud-specific card would have masked.
		for key, value := range in.Parameters {
			if !displayable(key, value) {
				return nil, errors.New("sensitive or nested parameters cannot be displayed for confirmation")
			}
		}
	}
	if s.mode == "oauth" {
		// Pin the user's token before asking for operation-specific consent.
		token, err = s.accessToken(ctx, caller, d)
		if errors.Is(err, confirmclient.ErrDeclined) {
			return declinedResult(), nil
		}
		if err != nil {
			return nil, err
		}
		if p.Name == "list_tools" {
			return s.upstream(ctx, token, in, true)
		}
		in.Product, in.Region = "OpenAPI-MCP", "see arguments"
	}
	log.Printf("requester=%q mode=%s operation=%s/%s region=%s confirm=%t", id, s.mode, in.Product, in.Action, in.Region, confirm)
	if confirm {
		if summary(in.Parameters) == "[参数过长]" {
			return nil, errors.New("parameters too long for confirmation")
		}
		if d != nil {
			err = d.Confirm(ctx, waitLimit)
			log.Printf("delegated requester=%q operation_id=%q approved=%t", id, d.OperationID(), err == nil)
			// A known refusal is a tool result. A protocol error would leave
			// the upstream agent unable to tell whether the write ran.
			if errors.Is(err, confirmclient.ErrDeclined) {
				return declinedResult(), nil
			}
		} else {
			err = s.confirm(ctx, caller, in, purpose)
		}
		if err != nil {
			return nil, err
		}
	}
	if s.mode == "oauth" {
		return s.upstream(ctx, token, in, false)
	}
	out, err := s.runCLI(ctx, in)
	if err != nil {
		return nil, fmt.Errorf("Aliyun CLI: %w", err)
	}
	return textResult(out), nil
}
