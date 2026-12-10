package service

import (
	"encoding/base64"
	"net/http"
	"strings"
)

const (
	openAIAuthorizationErrorHeader = "x-openai-authorization-error"
	openAIEncodedErrorJSONHeader   = "x-error-json"
	openAIAuthErrorHeaderMaxLen    = 160
)

// extractOpenAIAuthorizationErrorHeader 提取上游 x-openai-authorization-error 诊断头并做单行截断。
func extractOpenAIAuthorizationErrorHeader(headers http.Header) string {
	if headers == nil {
		return ""
	}
	raw := strings.TrimSpace(headers.Get(openAIAuthorizationErrorHeader))
	if raw == "" {
		return ""
	}
	raw = strings.NewReplacer("\r", " ", "\n", " ").Replace(raw)
	if len(raw) > openAIAuthErrorHeaderMaxLen {
		return raw[:openAIAuthErrorHeaderMaxLen]
	}
	return raw
}

// extractOpenAIErrorCode 依次从响应体 error.code 与 base64 编码的 x-error-json 头提取结构化错误码。
func extractOpenAIErrorCode(headers http.Header, body []byte) string {
	if code := strings.TrimSpace(extractUpstreamErrorCode(body)); code != "" {
		return code
	}
	if headers == nil {
		return ""
	}
	encoded := strings.TrimSpace(headers.Get(openAIEncodedErrorJSONHeader))
	if encoded == "" {
		return ""
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(encoded)
		if err != nil {
			return ""
		}
	}
	return strings.TrimSpace(extractUpstreamErrorCode(decoded))
}

// isOpenAIRuntimeAuthDenial 识别 Codex 官方协议（codex-rs/protocol/src/error.rs）定义的
// Runtime Auth 终态拒绝码。此类 401/403 无法通过原地重试或刷新原 OAuth 凭据修复。
func isOpenAIRuntimeAuthDenial(statusCode int, headers http.Header, body []byte) (string, bool) {
	if statusCode != http.StatusUnauthorized && statusCode != http.StatusForbidden {
		return "", false
	}
	code := extractOpenAIErrorCode(headers, body)
	switch code {
	case "runtime_assertion_invalid",
		"runtime_instance_paused",
		"runtime_instance_revoked",
		"invalid_agent_instance_assertion":
		return code, true
	default:
		return "", false
	}
}

// isOpenAIRequestAuthorizationDenied 识别上游在 HTTP 403 下返回的显式请求授权拒绝码（Codex #65570）。
func isOpenAIRequestAuthorizationDenied(statusCode int, headers http.Header, body []byte) bool {
	if statusCode != http.StatusForbidden {
		return false
	}
	return extractOpenAIErrorCode(headers, body) == "request_authorization_denied"
}
