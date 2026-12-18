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

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/redis/go-redis/v9"
)

type service struct {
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
func main() {
	s := &service{mode: required("ALIYUN_MODE"), bearer: required("ALIYUN_MCP_TOKEN"), encryptKey: required("FEISHU_CARD_ENCRYPT_KEY"),
		users: map[string]bool{}, cli: "/usr/local/bin/aliyun", prefix: "aliyun:mcp:v1:" + required("FEISHU_APP_ID") + ":",
		feishu: newFeishuClient(required("FEISHU_APP_ID"), required("FEISHU_APP_SECRET")),
		db:     redis.NewClient(&redis.Options{Addr: required("REDIS_ADDR"), Username: os.Getenv("REDIS_USERNAME"), Password: required("REDIS_PASSWORD"), ContextTimeoutEnabled: true})}
	s.feishu.identityType = strings.TrimSpace(os.Getenv("ALIYUN_FEISHU_IDENTITY_TYPE"))
	switch s.feishu.recipientType() {
	case "open_id", "user_id", "union_id":
	default:
		log.Fatal("invalid ALIYUN_FEISHU_IDENTITY_TYPE")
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
	srv := http.Server{Addr: ":8889", Handler: s.routes(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: 90 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

var implementation = &mcp.Implementation{Name: "aliyun-cli", Version: "1.0.0"}

func (s *service) routes() http.Handler {
	srv := mcp.NewServer(implementation, nil)
	props := object{"action": object{"type": "string"}, "parameters": object{"type": "object"}}
	add := func(name, title, desc string, properties object, required []string) {
		srv.AddTool(&mcp.Tool{Name: name, Title: title, Description: desc, InputSchema: object{"type": "object", "properties": properties, "required": required, "additionalProperties": false}}, s.call)
	}
	if s.mode == "ak" {
		props["product"] = object{"type": "string", "enum": slices.Sorted(maps.Keys(catalog()))}
		props["region"] = object{"type": "string"}
		add("describe_api", "按产品列出阿里云 API，或查看指定操作的参数，无需访问云资源", "List APIs for product, or describe one API by action without calling the cloud.", object{"product": props["product"], "action": props["action"]}, []string{"product"})
		add("call_api", "调用阿里云 API 查询或变更资源，写入和敏感读取需飞书审批", "Run an Alibaba Cloud API via Aliyun CLI with shared RAM credentials. Use PascalCase action and flat API parameters. Writes and sensitive reads require Feishu approval.", props, []string{"product", "action", "region"})
	} else {
		add("list_tools", "列出已配置的阿里云官方 MCP 服务提供的工具", "List tools on the configured official Alibaba Cloud MCP server.", object{}, []string{})
		add("call_tool", "按工具名和参数调用阿里云官方 MCP 工具", "Call a tool returned by list_tools. Set action to its exact name and parameters to its arguments.", props, []string{"action"})
	}
	m := http.NewServeMux()
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	m.HandleFunc("/aliyun/mcp", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") != "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+s.bearer)) != 1 {
			http.Error(w, "unauthorized", 401)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		handler.ServeHTTP(w, r)
	})
	m.HandleFunc("POST /aliyun/feishu/callback", s.feishuCallback)
	if s.mode == "oauth" {
		m.HandleFunc("GET /aliyun/oauth/callback", s.oauthCallback)
	}
	m.HandleFunc("GET /ready", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), time.Second)
		defer cancel()
		if s.db.Ping(ctx).Err() != nil {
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
func (s *service) call(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	p := req.Params
	id, _ := p.Meta["identity_id"].(string)
	purpose, _ := p.Meta["purpose"].(string)
	if !s.users[id] || id == "" {
		return nil, errors.New("trusted allowlisted identity required")
	}
	kind := s.feishu.recipientType()
	recipient, _ := p.Meta["feishu_"+kind].(string)
	caller := cardIdentity{Requester: id, Recipient: recipient, IdentityType: kind}
	var in invocation
	if len(p.Arguments) > 0 {
		dec := json.NewDecoder(bytes.NewReader(p.Arguments))
		dec.UseNumber()
		dec.DisallowUnknownFields()
		if dec.Decode(&in) != nil || dec.Decode(new(any)) != io.EOF {
			return nil, errors.New("invalid arguments")
		}
	}
	if in.Parameters == nil {
		in.Parameters = object{}
	}
	var token string
	if s.mode == "ak" {
		if p.Name == "describe_api" {
			return describe(in)
		}
		if p.Name != "call_api" || !validCLI(in) {
			return nil, errors.New("expected supported product, PascalCase action, region and flat API parameters")
		}
	} else {
		if p.Name != "list_tools" && (p.Name != "call_tool" || !toolName.MatchString(in.Action)) {
			return nil, errors.New("invalid upstream tool")
		}
		// Pin the user's token before asking for operation-specific consent.
		var err error
		token, err = s.accessToken(ctx, caller)
		if err != nil {
			return nil, err
		}
		if p.Name == "list_tools" {
			return s.upstream(ctx, token, in, true)
		}
		in.Product = "OpenAPI-MCP"
		in.Region = "see arguments"
	}
	confirm := !safeRead(in.Product, in.Action)
	if s.mode == "oauth" {
		confirm = !s.oauth.reads[in.Action]
	}
	log.Printf("requester=%q mode=%s operation=%s/%s region=%s confirm=%t", id, s.mode, in.Product, in.Action, in.Region, confirm)
	if confirm {
		if summary(in.Parameters) == "[参数过长]" {
			return nil, errors.New("parameters too long for confirmation")
		}
		if err := s.confirm(ctx, caller, in, purpose); err != nil {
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
