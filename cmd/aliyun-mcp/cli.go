package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aliyun/aliyun-cli/v3/bundledmeta"
	"github.com/aliyun/aliyun-cli/v3/canonicalmeta"
	"github.com/aliyun/aliyun-cli/v3/sysconfig/throttlingretry"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Product commands only. Never accept CLI options, local commands or plugins.
var metadata = canonicalmeta.NewReader(bundledmeta.Metadatas)
var catalog = sync.OnceValue(func() map[string]canonicalmeta.ProductEntry {
	index, err := metadata.ReadProducts()
	if err != nil {
		return nil
	}
	products := make(map[string]canonicalmeta.ProductEntry)
	pattern := regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	for _, p := range index.Products {
		name := strings.ToLower(p.Code)
		if p.Distribution != "" || p.Version == "" || !pattern.MatchString(name) || len(p.APIs) == 0 {
			continue
		}
		switch name {
		case "configure", "config", "utils", "version", "help", "oss", "ossutil", "sls", "plugin", "login", "logout", "upgrade", "update", "completion":
			continue
		}
		products[name] = p
	}
	return products
})

func describe(in invocation) (*mcp.CallToolResult, error) {
	p, ok := catalog()[in.Product]
	if !ok {
		return nil, errors.New("unknown product")
	}
	if in.Action == "" {
		data, _ := json.Marshal(p.APIs)
		return textResult(string(data)), nil
	}
	if !slices.Contains(p.APIs, in.Action) {
		return nil, errors.New("unknown API")
	}
	a, err := metadata.ReadAPI(in.Product, p.Version, in.Action)
	if err != nil {
		return nil, errors.New("API metadata unavailable")
	}
	args := map[string]string{}
	for _, v := range a.Parameters {
		kind := v.Type
		if v.Required {
			kind += " (required)"
		}
		args[v.RawName] = kind
	}
	data, _ := json.Marshal(object{"description": a.DescriptionZh, "example": a.CamelExample, "parameters": args, "confirm": !safeRead(in.Product, in.Action)})
	return textResult(string(data)), nil
}

var actionName = regexp.MustCompile(`^[A-Z][a-zA-Z0-9]{1,127}$`)
var regionName = regexp.MustCompile(`^[a-z][a-z0-9-]{1,47}$`)
var paramName = regexp.MustCompile(`^[A-Z][a-zA-Z0-9._-]{0,127}$`)

func validCLI(in invocation) bool {
	if !slices.Contains(catalog()[in.Product].APIs, in.Action) || !actionName.MatchString(in.Action) || !regionName.MatchString(in.Region) {
		return false
	}
	for k, v := range in.Parameters {
		if !paramName.MatchString(k) || strings.HasSuffix(strings.ToUpper(k), "-FILE") {
			return false
		}
		switch strings.ToLower(k) {
		case "regionid":
			if v != in.Region {
				return false
			}
		case "action", "version", "accesskeyid", "accesskeysecret", "securitytoken", "signature", "endpoint", "region", "profile", "host", "method", "uri", "url", "headers", "yes", "force":
			return false
		}
		switch x := v.(type) {
		case bool, json.Number:
		case string:
			if strings.HasPrefix(x, "-") || strings.ContainsRune(x, 0) || strings.HasPrefix(x, "file://") {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// Use the same PascalCase parameter lookup as --cli-input-json. Unknown flags,
// operation selectors and request-control headers must not reach the CLI.
func catalogParameters(in invocation) bool {
	api, err := metadata.ReadAPI(in.Product, catalog()[in.Product].Version, in.Action)
	if err != nil || api.Operation == nil || api.Operation.Action != in.Action {
		return false
	}
	for k := range in.Parameters {
		if strings.EqualFold(k, "product") || strings.HasPrefix(strings.ToLower(k), "x-acs-") || api.FindLegacyParameter(k) == nil {
			return false
		}
	}
	return true
}

// Some read-only operations grant access or expose secrets. Require
// confirmation for these even if the product catalog classifies them as reads.
var sensitiveRead = regexp.MustCompile(`(?i)secret|password|passwd|token|credential|key|certificate|signature|auth|session|cookie|login|config|connection|vpn|vnc|console|output|screen|userData|script|command|download|upload|url|content|code|log[s]?$|message|payload|record|queryresult|decrypt|object|private|manifest|template|variable|environment|invocation|kube|file|backup|ticket|proxy|terminal|sensitive`)
var readVerb = regexp.MustCompile(`^(Describe|List|Get|Query)[A-Z]`)

func safeRead(product, action string) bool {
	_, safe := classifyRead(product, action)
	return safe
}

// Sensitive reads require confirmation but may use an explicit read grant.
func classifyRead(product, action string) (read, safe bool) {
	p, ok := catalog()[product]
	if !ok || !slices.Contains(p.APIs, action) || !readVerb.MatchString(action) {
		return false, false
	}
	raw, err := fs.ReadFile(bundledmeta.Metadatas, "canonical/"+product+"/"+p.Version+"/"+action+".json")
	if err != nil {
		return false, false
	}
	var meta struct {
		Operation struct {
			Action string
			Type   string `json:"operation_type"`
			Kind   string `json:"system_operation_type"`
		}
		Responses json.RawMessage
	}
	if json.Unmarshal(raw, &meta) != nil || meta.Operation.Action != action || meta.Operation.Type != "read" || (meta.Operation.Kind != "get" && meta.Operation.Kind != "list") {
		return false, false
	}
	// Response field names are a second check for otherwise ordinary read verbs.
	return true, !sensitiveRead.MatchString(action) && !credentialField.Match(meta.Responses)
}

var credentialField = regexp.MustCompile(`(?i)"[a-z0-9_]*(?:password|secret|credential|privatekey|securitytoken|accesstoken|kubeconfig|downloadurl|presignedurl|userdata|connectionstring)[a-z0-9_]*"\s*:`)

type limitedOutput struct{ buf bytes.Buffer }

func (b *limitedOutput) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) > 4<<20 {
		return 0, errors.New("output limit exceeded")
	}
	return b.buf.Write(p)
}

func (s *service) runCLI(parent context.Context, in invocation) (string, error) {
	ctx, cancel := context.WithTimeout(parent, 90*time.Second)
	defer cancel()
	home, err := os.MkdirTemp("", "aliyun-call-")
	if err != nil {
		return "", errors.New("temporary directory unavailable")
	}
	defer os.RemoveAll(home)
	args := []string{in.Product, in.Action, "--region", in.Region}
	if len(in.Parameters) > 0 {
		data, err := json.Marshal(in.Parameters)
		if err != nil || os.WriteFile(home+"/input.json", data, 0600) != nil {
			return "", errors.New("invalid API input")
		}
		args = append(args, "--cli-input-json", home+"/input.json")
	}
	cmd := exec.CommandContext(ctx, s.cli, args...)
	cmd.Dir = home
	cmd.Env = []string{"HOME=" + home, "PATH=/usr/local/bin:/usr/bin:/bin", "ALIBABA_CLOUD_ACCESS_KEY_ID=" + s.ak, "ALIBABA_CLOUD_ACCESS_KEY_SECRET=" + s.sk, "ALIBABA_CLOUD_REGION_ID=" + in.Region, "ALIBABA_CLOUD_CLI_NO_UPDATE_NOTIFIER=1"}
	var out limitedOutput
	if s.infra != nil {
		// The CLI separately retries throttling responses by default, even
		// with a zero transport retry count. One claim authorizes one attempt.
		cmd.Args = append(cmd.Args, "--retry-count", "0")
		cmd.Env = append(cmd.Env, throttlingretry.EnvEnabled+"=false")
	}
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return "", errors.New("call failed or output limit exceeded; verify the cloud operation outcome before retrying")
	}
	if bytes.Contains(out.buf.Bytes(), []byte(s.sk)) || bytes.Contains(out.buf.Bytes(), []byte(s.ak)) {
		return "", errors.New("credential material blocked")
	}
	return out.buf.String(), nil
}
