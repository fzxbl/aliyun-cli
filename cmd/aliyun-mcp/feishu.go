// Adapted for Aliyun from fzxbl/volcengine-cli internal-v0.1.6 (Apache-2.0).
// Changes: strict callback namespace, request-bound decisions, RAM OAuth cards.
package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

const (
	feishuDefaultBaseURL = "https://open.feishu.cn"
)

// feishuClient 是最小飞书客户端，仅依赖标准库，并缓存 tenant_access_token。
type feishuClient struct {
	appID, appSecret string

	baseURL string
	http    *http.Client

	mu        sync.Mutex
	token     string
	expiresAt time.Time
}

func newFeishuClient(appID, appSecret string) *feishuClient {
	return &feishuClient{
		appID:     appID,
		appSecret: appSecret,

		baseURL: feishuDefaultBaseURL,
		http:    &http.Client{Timeout: 15 * time.Second, CheckRedirect: noRedirect},
	}
}

func (c *feishuClient) doJSON(ctx context.Context, path, bearer string, payload interface{}, out interface{}) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("feishu %s: http %d", path, resp.StatusCode)
	}
	return json.Unmarshal(body, out)
}

func (c *feishuClient) tenantToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && time.Now().Before(c.expiresAt) {
		return c.token, nil
	}
	var res struct {
		Code   int    `json:"code"`
		Msg    string `json:"msg"`
		Token  string `json:"tenant_access_token"`
		Expire int    `json:"expire"`
	}
	err := c.doJSON(ctx, "/open-apis/auth/v3/tenant_access_token/internal", "",
		map[string]string{"app_id": c.appID, "app_secret": c.appSecret}, &res)
	if err != nil {
		return "", err
	}
	if res.Code != 0 || res.Token == "" {
		return "", fmt.Errorf("feishu tenant_access_token: code %d: %s", res.Code, res.Msg)
	}
	// 提前 60 秒过期，避免边界时刻使用失效 token。
	ttl := time.Duration(res.Expire)*time.Second - 60*time.Second
	if ttl < 0 {
		ttl = 0
	}
	c.token = res.Token
	c.expiresAt = time.Now().Add(ttl)
	return c.token, nil
}

func feishuDecrypt(encrypt, key string) (string, error) {
	buf, err := base64.StdEncoding.DecodeString(encrypt)
	if err != nil {
		return "", fmt.Errorf("base64 解码: %w", err)
	}
	if len(buf) <= aes.BlockSize || (len(buf)-aes.BlockSize)%aes.BlockSize != 0 {
		return "", fmt.Errorf("密文长度非法: %d", len(buf))
	}
	sum := sha256.Sum256([]byte(key))
	block, err := aes.NewCipher(sum[:])
	if err != nil {
		return "", err
	}
	iv, data := buf[:aes.BlockSize], buf[aes.BlockSize:]
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(data, data)
	// 去 PKCS7 填充，完整校验末 n 字节都等于 n（防越界/伪造）。
	n := int(data[len(data)-1])
	if n <= 0 || n > aes.BlockSize || n > len(data) {
		return "", fmt.Errorf("PKCS7 填充非法")
	}
	for _, b := range data[len(data)-n:] {
		if int(b) != n {
			return "", fmt.Errorf("PKCS7 填充非法")
		}
	}
	return string(data[:len(data)-n]), nil
}

func (c *feishuClient) sendMessage(ctx context.Context, openID, kind string, body interface{}) error {
	tat, err := c.tenantToken(ctx)
	if err != nil {
		return err
	}
	content, err := json.Marshal(body)
	if err != nil {
		return err
	}
	var res struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
	}
	err = c.doJSON(ctx, "/open-apis/im/v1/messages?receive_id_type=open_id", tat, map[string]string{
		"receive_id": openID,
		"msg_type":   kind,
		"content":    string(content),
	}, &res)
	if err != nil {
		return err
	}
	if res.Code != 0 {
		return fmt.Errorf("feishu send message: code %d: %s", res.Code, res.Msg)
	}
	return nil
}

// verifyFeishuCardSignature 校验卡片回调 X-Lark-Signature：hex(sha256(timestamp+nonce+encryptKey+rawBody))。
func verifyFeishuCardSignature(timestamp, nonce, encryptKey, rawBody, signature string) bool {
	sum := sha256.Sum256([]byte(timestamp + nonce + encryptKey + rawBody))
	expected := hex.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(expected), []byte(signature)) == 1
}

const maxFeishuCallbackBody = 1 << 20

type feishuCallbackPayload struct {
	// Encrypt 在加密模式下承载整个密文信封 {"encrypt":...}。
	Encrypt   string `json:"encrypt"`
	Type      string `json:"type"`
	Challenge string `json:"challenge"`
	OpenID    string `json:"open_id"`
	Operator  struct {
		OpenID string `json:"open_id"`
	} `json:"operator"`
	Action feishuCallbackAction `json:"action"`
	// Event 承载事件订阅 card.action.trigger（schema 2.0）的点击人与按钮数据。
	Event struct {
		OpenID   string `json:"open_id"`
		Operator struct {
			OpenID string `json:"open_id"`
		} `json:"operator"`
		Action feishuCallbackAction `json:"action"`
	} `json:"event"`
}

type feishuCallbackAction struct {
	Value json.RawMessage `json:"value"`
}

type feishuActionValue struct {
	NS     string `json:"ns"`
	Action string `json:"action"`
	Token  string `json:"token"`
}

// parse reads the button value, which may be a JSON object or a JSON-encoded string.
func (a feishuCallbackAction) parse() (v feishuActionValue) {
	if len(a.Value) == 0 {
		return
	}
	if json.Unmarshal(a.Value, &v) == nil && (v.Action != "" || v.Token != "") {
		return
	}
	var s string
	if json.Unmarshal(a.Value, &s) == nil {
		_ = json.Unmarshal([]byte(s), &v)
	}
	return
}

// value 取按钮回传的业务 token/action：顶层优先，否则取 schema 2.0 的 event.action。
func (p feishuCallbackPayload) value() feishuActionValue {
	if v := p.Action.parse(); v.Token != "" {
		return v
	}
	return p.Event.Action.parse()
}

// operator 取点击人（open_id，由飞书填充、不可伪造）：顶层/event 下各处回退。
func (p feishuCallbackPayload) operator() string {
	for _, id := range []string{p.Operator.OpenID, p.OpenID, p.Event.Operator.OpenID, p.Event.OpenID} {
		if id != "" {
			return id
		}
	}
	return ""
}

// decodeFeishuPayload 解出回调明文：若 body 是 {"encrypt":...} 则用 encryptKey 解密后解析，
// 否则直接解析原始 body。encrypted 标明是否为加密信封（供防伪造判定）。
func decodeFeishuPayload(raw []byte, encryptKey string) (p feishuCallbackPayload, encrypted bool, err error) {
	var env feishuCallbackPayload
	if err = json.Unmarshal(raw, &env); err != nil {
		return
	}
	if env.Encrypt == "" {
		return env, false, nil
	}
	dec, derr := feishuDecrypt(env.Encrypt, encryptKey)
	if derr != nil {
		return p, true, derr
	}
	if err = json.Unmarshal([]byte(dec), &p); err != nil {
		return p, true, err
	}
	return p, true, nil
}
