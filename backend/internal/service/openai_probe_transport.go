package service

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/tlsfingerprint"
	"github.com/Wei-Shaw/sub2api/internal/service/basispoints"
	"github.com/google/uuid"
	"github.com/tidwall/gjson"
)

// applyModelTraceCodexHeaders 仅构造探测身份，复用现有纯函数，不改变 Codex 业务链路。
func applyModelTraceCodexHeaders(req *http.Request, account *Account) {
	req.Host = "chatgpt.com"
	req.Header.Set("Accept", "text/event-stream")
	// 与 Codex 业务链路对齐，剥离已废弃的 OpenAI-Beta: responses=experimental。
	stripOpenAILegacyResponsesBeta(req.Header)
	canonical := resolveCodexOutboundIdentity("")
	req.Header.Set("Originator", canonical.originator)
	ua := strings.TrimSpace(account.GetOpenAIUserAgent())
	if ua == "" {
		ua = canonical.userAgent
	}
	req.Header.Set("User-Agent", ua)
	setOpenAIChatGPTAccountHeaders(req.Header, account)
	enforceCodexIdentityHeadersWithUA(req.Header, account.GetOpenAIUserAgent())
}

// resolveModelTraceCodexInstallationID 为 Codex 探测提供账号级稳定的 installation_id，
// 优先复用账号配置的 device_id，其次从账号命名空间确定性派生，避免每次探测凭空产生新设备标识。
func resolveModelTraceCodexInstallationID(account *Account) string {
	if account != nil {
		if deviceID := account.GetOpenAIDeviceID(); deviceID != "" {
			return deviceID
		}
		if ns := codexAccountIdentityNamespace(account); ns != "" {
			return deriveStableUUIDv4("sub2api:modeltrace-install-id:v1:" + ns)
		}
	}
	return uuid.NewString()
}

type modelTraceCaller interface {
	Call(context.Context, *Account, string, string, string) (ProbeReply, error)
}
type ProbeReply struct {
	Text          string
	Status        int
	UpstreamModel string
	ResponseModel string
}

// 凭证错误无法通过重复挑战恢复，直接结束当前组合。
type modelTraceCredentialError string

func (e modelTraceCredentialError) Error() string { return string(e) }

// OpenAIProbeTransport 仅读取现有凭证并发送请求；不依赖凭证刷新或账号状态写入。
type OpenAIProbeTransport struct {
	upstream HTTPUpstream
	profiles *TLSFingerprintProfileService
}

func NewOpenAIProbeTransport(upstream HTTPUpstream, profiles *TLSFingerprintProfileService) *OpenAIProbeTransport {
	return &OpenAIProbeTransport{upstream: upstream, profiles: profiles}
}
func (p *OpenAIProbeTransport) Call(ctx context.Context, account *Account, protocol, model, prompt string) (ProbeReply, error) {
	reply := ProbeReply{}
	if err := ctx.Err(); err != nil {
		return reply, err
	}
	if !ModelTraceEligible(account) {
		return reply, errors.New("账号不可探测")
	}
	// 只读当前凭证；刷新与凭证缓存完全由已有上游实现负责。
	token := strings.TrimSpace(account.GetOpenAIAccessToken())
	if token == "" {
		return reply, modelTraceCredentialError("缺少探测凭证")
	}
	if expires := account.GetCredentialAsTime("expires_at"); expires != nil && !time.Now().Before(*expires) {
		return reply, modelTraceCredentialError("探测凭证已过期")
	}
	var err error
	mapped := account.GetMappedModel(model)
	payload := map[string]any{"model": mapped, "stream": true, "store": false, "input": []any{map[string]any{"role": "user", "content": []any{map[string]any{"type": "input_text", "text": prompt}}}}, "reasoning": map[string]any{"effort": "low"}}
	var req *http.Request
	var bridge *basispoints.Bridge
	if protocol == "bps" {
		raw, _ := json.Marshal(payload)
		body, b, prepareErr := basispoints.Prepare(raw, "modeltrace:"+uuid.NewString(), nil)
		if prepareErr != nil {
			return reply, errors.New("BPS 请求构造失败")
		}
		bridge = b
		id := excelBPSAccountID(account, token)
		if id == "" {
			return reply, modelTraceCredentialError("缺少 ChatGPT 账号标识")
		}
		requestCtx := WithHTTPUpstreamRedirectsDisabled(WithHTTPUpstreamProfile(ctx, HTTPUpstreamProfileLongStream))
		req, err = newExcelBPSRequest(requestCtx, body, token, id)
	} else if protocol == "codex" {
		mapped = normalizeOpenAIModelForUpstream(account, mapped)
		payload["model"] = mapped
		payload["instructions"] = "You are Codex, a coding agent based on GPT-5"
		if strings.HasPrefix(mapped, "gpt-6") {
			payload["instructions"] = "You are Codex, an agent based on GPT-6"
		}
		payload["service_tier"] = "priority"
		session := uuid.NewString()
		turnID := uuid.Must(uuid.NewV7()).String()
		windowID := session + ":0"
		installationID := resolveModelTraceCodexInstallationID(account)
		turnMeta := map[string]any{
			"installation_id":         installationID,
			"session_id":              session,
			"thread_id":               session,
			"turn_id":                 turnID,
			"window_id":               windowID,
			"turn_started_at_unix_ms": time.Now().UnixMilli(),
		}
		turnMetaJSON, _ := marshalCodexTurnMetadata(turnMeta)
		payload["client_metadata"] = map[string]any{
			"x-codex-installation-id":  installationID,
			"session_id":               session,
			"thread_id":                session,
			"turn_id":                  turnID,
			"x-codex-window-id":        windowID,
			openAIWSTurnMetadataHeader: string(turnMetaJSON),
		}
		payload["prompt_cache_key"] = session
		// 账号开启设备/会话指纹收敛时，探测请求复用同一套收敛 ID，保证体头一致且与正常业务流量共享指纹。
		fingerprintIDs := resolveCodexFingerprintIDs(account, session, account.GetCodexFingerprintMode())
		if fingerprintIDs != nil {
			applyCodexFingerprintClientMetadata(payload, fingerprintIDs)
		}
		body, _ := json.Marshal(payload)
		req, err = http.NewRequestWithContext(WithHTTPUpstreamProfile(ctx, HTTPUpstreamProfileOpenAI), http.MethodPost, chatgptCodexAPIURL, bytes.NewReader(body))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+token)
			applyModelTraceCodexHeaders(req, account)
			req.Header.Set("session_id", session)
			req.Header.Set("conversation_id", session)
			req.Header.Set("session-id", session)
			req.Header.Set("thread-id", session)
			req.Header.Set("x-codex-window-id", windowID)
			req.Header.Set("x-client-request-id", session)
			req.Header.Set(openAIWSTurnMetadataHeader, string(turnMetaJSON))
			if fingerprintIDs != nil {
				applyCodexFingerprintHeaders(req.Header, fingerprintIDs)
				if convergedSession := strings.TrimSpace(req.Header.Get("session_id")); convergedSession != "" {
					req.Header.Set("conversation_id", convergedSession)
				}
			}
			// 对齐 Codex 0.175.0+：确保顶层 x-codex-installation-id 与请求体 client_metadata 一致。
			syncCodexInstallationIDHeaderFromBody(req.Header, account, body)
			enforceCodexIdentityHeadersWithUA(req.Header, account.GetOpenAIUserAgent())
			account.ApplyHeaderOverrides(req.Header)
			// 补注真实 Codex 会话级特性头与路由提示头，与网关正常转发保持一致。
			applyOpenAICodexBetaFeatures(nil, account, req.Header)
			setOpenAICodexRoutingHintFromBody(req.Header, account, body)
		}
	} else if protocol == "image" {
		if !usesCodexDirectImages(mapped) {
			return reply, errors.New("模型不支持图片直调探测")
		}
		// 最小成本图片探测：单张 1024x1024、low 画质、webp，2.6 系列额外附带 complexity=low。
		imagePayload := map[string]any{
			"model":         mapped,
			"prompt":        "a simple solid blue dot on white background",
			"size":          "1024x1024",
			"quality":       "low",
			"output_format": "webp",
		}
		if strings.HasPrefix(mapped, "gpt-image-2.6-") {
			imagePayload["complexity"] = "low"
		}
		body, _ := json.Marshal(imagePayload)
		imageURL := strings.TrimSuffix(chatgptCodexAPIURL, "/responses") + "/images/generations"
		req, err = http.NewRequestWithContext(WithHTTPUpstreamProfile(ctx, HTTPUpstreamProfileOpenAI), http.MethodPost, imageURL, bytes.NewReader(body))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+token)
			applyModelTraceCodexHeaders(req, account)
			req.Header.Set("Accept", "application/json")
			// 对齐 Codex 防反代头：复用账号级稳定/收敛 installation_id、特性头与路由提示头。
			installationID := resolveModelTraceCodexInstallationID(account)
			if ids := resolveCodexFingerprintIDs(account, "", account.GetCodexFingerprintMode()); ids != nil && ids.installationID != "" {
				installationID = ids.installationID
			}
			req.Header.Set("x-codex-installation-id", installationID)
			enforceCodexIdentityHeadersWithUA(req.Header, account.GetOpenAIUserAgent())
			account.ApplyHeaderOverrides(req.Header)
			applyOpenAICodexBetaFeatures(nil, account, req.Header)
			setOpenAICodexRoutingHintFromBody(req.Header, account, body)
		}
	} else {
		return reply, errors.New("不支持的探测协议")
	}
	reply.UpstreamModel = mapped
	if err != nil {
		return reply, errors.New("探测请求构造失败")
	}
	proxy := ""
	if account.Proxy != nil {
		proxy = account.Proxy.URL()
	}
	var profile *tlsfingerprint.Profile
	if p.profiles != nil && (protocol == "codex" || protocol == "image") {
		profile = p.profiles.ResolveTLSProfile(account)
	}
	var resp *http.Response
	if protocol == "bps" {
		resp, err = p.upstream.Do(req, proxy, account.ID, account.Concurrency)
	} else {
		resp, err = p.upstream.DoWithTLS(req, proxy, account.ID, account.Concurrency, profile)
	}
	if err != nil {
		return reply, errors.New("探测网络请求失败")
	}
	defer resp.Body.Close()
	reply.Status = resp.StatusCode
	if resp.StatusCode != http.StatusOK {
		return reply, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if protocol == "image" {
		rawResp, readErr := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		if readErr != nil {
			return reply, errors.New("图片探测响应读取中断")
		}
		results, parseErr := parseCodexDirectImagesResponse(rawResp)
		if parseErr != nil {
			return reply, errors.New("图片探测响应无效")
		}
		responseModel := strings.TrimSpace(gjson.GetBytes(rawResp, "model").String())
		if responseModel == "" && len(results) > 0 {
			responseModel = strings.TrimSpace(results[0].Model)
		}
		reply.ResponseModel = responseModel
		return reply, nil
	}
	var stream io.Reader = resp.Body
	if bridge != nil {
		converted := bridge.Stream(resp.Body)
		defer converted.Close()
		stream = converted
	}
	reply.Text, err = readProbeResponse(stream)
	return reply, err
}

func readProbeResponse(reader io.Reader) (string, error) {
	scanner := bufio.NewScanner(io.LimitReader(reader, 2<<20))
	scanner.Buffer(make([]byte, 4096), 1<<20)
	var text strings.Builder
	completed := false
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if data == "[DONE]" {
			continue
		}
		var event struct {
			Type     string `json:"type"`
			Delta    string `json:"delta"`
			Response struct {
				Output []struct {
					Content []struct {
						Type string `json:"type"`
						Text string `json:"text"`
					} `json:"content"`
				} `json:"output"`
			} `json:"response"`
		}
		if json.Unmarshal([]byte(data), &event) != nil {
			continue
		}
		switch event.Type {
		case "response.output_text.delta":
			text.WriteString(event.Delta)
		case "response.completed":
			completed = true
			if text.Len() == 0 {
				for _, o := range event.Response.Output {
					for _, c := range o.Content {
						if c.Type == "output_text" {
							text.WriteString(c.Text)
						}
					}
				}
			}
		case "error", "response.failed", "response.incomplete":
			return "", errors.New("上游未完成探测响应")
		}
		if text.Len() > 256<<10 {
			return "", errors.New("探测响应过长")
		}
	}
	if err := scanner.Err(); err != nil {
		return "", errors.New("探测响应读取中断")
	}
	if !completed {
		return "", errors.New("探测响应未完成")
	}
	return text.String(), nil
}
