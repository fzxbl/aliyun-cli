package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

const waitLimit = 5 * time.Minute

type object = map[string]any

func randomID() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("random source unavailable")
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func plain(text string) object { return object{"tag": "plain_text", "content": text} }
func card(title, body string, buttons ...object) object {
	elements := []object{{"tag": "div", "text": plain(body)}}
	if len(buttons) > 0 {
		elements = append(elements, object{"tag": "action", "actions": buttons})
	}
	return object{"config": object{"update_multi": true, "enable_forward": false}, "header": object{"title": plain(title), "template": "blue"}, "elements": elements}
}
func decisionButton(token, action, label, style string) object {
	return object{"tag": "button", "type": style, "text": plain(label), "value": object{"ns": "aliyun", "token": token, "action": action}}
}

// The pending value binds an unguessable nonce to a purpose and requester.
// Only one decision can replace it. Late callbacks cannot wake another call.
var decide = redis.NewScript(`
if redis.call('GET', KEYS[1]) ~= ARGV[1] then return 0 end
local ttl = redis.call('PTTL', KEYS[1])
if ttl <= 0 then return 0 end
redis.call('PSETEX', KEYS[1], ttl, ARGV[2])
return 1`)

type cardIdentity struct {
	Requester, Recipient, IdentityType string
}

func (s *service) validCaller(c cardIdentity) bool {
	kind := "user_id"
	if s.infra == nil {
		kind = s.feishu.recipientType()
	}
	return s.users[c.Requester] && c.Requester != "" && c.IdentityType == kind && c.Recipient != "" && strings.TrimSpace(c.Recipient) == c.Recipient
}

// Store the complete binding server-side. Callback data never supplies the business principal.
func (s *service) pendingCaller(owner, kind string) (c cardIdentity, ok bool) {
	if !strings.HasPrefix(owner, kind) || json.Unmarshal([]byte(owner[len(kind):]), &c) != nil {
		return c, false
	}
	return c, s.validCaller(c)
}

func (s *service) sendCard(ctx context.Context, caller cardIdentity, msg object) error {
	if err := s.feishu.sendMessage(ctx, caller.Recipient, "interactive", msg); err != nil {
		return errors.New("cannot deliver Feishu card")
	}
	return nil
}

// Register the nonce before delivery so even an immediate browser redirect can find it.
func (s *service) wait(ctx context.Context, token, kind string, caller cardIdentity, deliver func() error) (string, error) {
	if !s.validCaller(caller) {
		return "", errors.New("trusted Feishu recipient required")
	}
	binding, err := json.Marshal(caller)
	if err != nil {
		return "", err
	}
	owner := kind + string(binding)
	key := s.prefix + "pending:" + token
	ok, err := s.db.SetNX(ctx, key, owner, waitLimit).Result()
	if err != nil || !ok {
		return "", errors.New("cannot start authorization")
	}
	defer func() {
		c, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		s.db.Del(c, key)
	}()
	if err := deliver(); err != nil {
		return "", err
	}
	tick := time.NewTicker(350 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return "", errors.New("authorization timed out or canceled")
		case <-tick.C:
			v, err := s.db.Get(ctx, key).Result()
			if err != nil || ctx.Err() != nil {
				return "", errors.New("authorization expired or unavailable")
			}
			if v != owner {
				return v, nil
			}
		}
	}
}

var sensitive = regexp.MustCompile("(?i)pass|secret|token|key|credential|auth|cookie|signature|userdata|script|content|command|body|policy|certificate|private|session")

func displayable(k string, v any) bool {
	switch v.(type) {
	case string, bool, json.Number:
		return !sensitive.MatchString(k)
	}
	return false
}

func summary(params object) string {
	safe := object{}
	for k, v := range params {
		if displayable(k, v) {
			safe[k] = v
		} else {
			safe[k] = "[隐藏]"
		}
	}
	b, _ := json.Marshal(safe)
	if len(b) > 2000 {
		return "[参数过长]"
	}
	return string(b)
}
func (s *service) confirm(ctx context.Context, caller cardIdentity, in invocation, purpose string) error {
	ctx, cancel := context.WithTimeout(ctx, waitLimit)
	defer cancel()
	token := randomID()
	if len(purpose) > 300 {
		purpose = "[说明过长]"
	}
	body := fmt.Sprintf("身份模式 %s · 发起人 %s\n操作 %s / %s\n地域 %s\n参数 %s\n调用目的（模型提供）%s\n仅同意本次操作，5 分钟内有效。", s.mode, caller.Requester, in.Product, in.Action, in.Region, summary(in.Parameters), purpose)
	msg := card("阿里云操作确认", body, decisionButton(token, "approve", "同意", "primary"), decisionButton(token, "reject", "拒绝", "danger"))
	v, err := s.wait(ctx, token, "C", caller, func() error { return s.sendCard(ctx, caller, msg) })
	if err != nil {
		return err
	}
	if v != "approved" {
		return errors.New("operation rejected")
	}
	return ctx.Err()
}

func (s *service) feishuCallback(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxFeishuCallbackBody))
	h := r.Header
	if err != nil || !verifyFeishuCardSignature(h.Get("X-Lark-Request-Timestamp"), h.Get("X-Lark-Request-Nonce"), s.encryptKey, string(raw), h.Get("X-Lark-Signature")) {
		http.Error(w, "invalid signature", 403)
		return
	}
	p, _, err := decodeFeishuPayload(raw, s.encryptKey)
	v, id := p.value(), p.operator(s.feishu.recipientType())
	if err != nil || v.NS != "aliyun" || id == "" || len(v.Token) != 43 {
		http.Error(w, "invalid callback", 403)
		return
	}
	kind, result, label := "C", "rejected", "已拒绝，未执行"
	switch v.Action {
	case "approve":
		result = "approved"
		label = "已同意本次调用"
	case "reject":
	case "cancel":
		kind = "L"
		label = "已取消登录"
	default:
		http.Error(w, "invalid action", 400)
		return
	}
	key := s.prefix + "pending:" + v.Token
	expected, err := s.db.Get(r.Context(), key).Result()
	if err != nil && err != redis.Nil {
		http.Error(w, "unavailable", 503)
		return
	}
	caller, ok := s.pendingCaller(expected, kind)
	if !ok || caller.Recipient != id {
		http.Error(w, "invalid or expired callback", 403)
		return
	}
	n, err := decide.Run(r.Context(), s.db, []string{key}, expected, result).Int()
	if err != nil {
		http.Error(w, "unavailable", 503)
		return
	}
	if n == 0 {
		label = "已处理、过期或非本人操作"
	}
	log.Printf("Feishu operator=%q decision=%s accepted=%t", id, result, n == 1)
	w.Header().Set("Content-Type", "application/json")
	reply := object{"toast": object{"type": "info", "content": label}}
	if n == 1 {
		reply["card"] = object{"type": "raw", "data": card("阿里云", label)}
	}
	json.NewEncoder(w).Encode(reply)
}
