package service

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/tlsfingerprint"
	"github.com/stretchr/testify/require"
)

// 未实现的账号写入方法经 nil 接口调用立即 panic，确保任何状态副作用都会使测试失败。
type probeAccountRepo struct {
	AccountRepository
	account *Account
	writes  int
}

func (r *probeAccountRepo) GetByID(context.Context, int64) (*Account, error) {
	a := *r.account
	a.Credentials = shallowCopyMap(r.account.Credentials)
	a.Extra = shallowCopyMap(r.account.Extra)
	return &a, nil
}
func (r *probeAccountRepo) ListAllWithFilters(context.Context, string, string, string, string, int64, string) ([]Account, error) {
	return []Account{*r.account}, nil
}

type probeHTTP struct {
	HTTPUpstream
	status  int
	body    string
	err     error
	request *http.Request
	proxy   string
}

func (p *probeHTTP) Do(req *http.Request, proxy string, _ int64, _ int) (*http.Response, error) {
	p.request = req
	p.proxy = proxy
	if p.err != nil {
		return nil, p.err
	}
	return &http.Response{StatusCode: p.status, Header: http.Header{"X-Codex-Primary-Used-Percent": []string{"100"}}, Body: io.NopCloser(strings.NewReader(p.body))}, nil
}
func (p *probeHTTP) DoWithTLS(req *http.Request, proxy string, id int64, n int, _ *tlsfingerprint.Profile) (*http.Response, error) {
	return p.Do(req, proxy, id, n)
}
func probeTestAccount() *Account {
	return &Account{ID: 42, Platform: PlatformOpenAI, Type: AccountTypeOAuth, Status: StatusActive, Schedulable: true, Credentials: map[string]any{"access_token": "access", "refresh_token": "refresh", "chatgpt_account_id": "account-42", "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339)}, Extra: map[string]any{"openai_excel_bps": true, "openai_excel_bps_auto_disable_on_403": true}}
}
func TestModelTraceCredentialReadOnly(t *testing.T) {
	for _, scenario := range []string{"valid", "expired", "missing", "canceled"} {
		t.Run(scenario, func(t *testing.T) {
			account := probeTestAccount()
			if scenario == "expired" {
				account.Credentials["expires_at"] = time.Now().Add(-time.Hour).Format(time.RFC3339)
			}
			if scenario == "missing" {
				delete(account.Credentials, "access_token")
			}
			before, _ := json.Marshal(account)
			upstream := &probeHTTP{status: 200, body: "data: {\"type\":\"response.completed\"}\n\n"}
			transport := &OpenAIProbeTransport{upstream: upstream}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if scenario == "canceled" {
				cancel()
			}
			_, err := transport.Call(ctx, account, "codex", "gpt-6-astra", "数字挑战")
			if scenario == "valid" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				require.Nil(t, upstream.request)
			}
			after, _ := json.Marshal(account)
			require.JSONEq(t, string(before), string(after))
		})
	}
}
func TestModelTraceRequestStateIsolation(t *testing.T) {
	for _, protocol := range []string{"codex", "text"} {
		for _, status := range []int{200, 401, 403, 429, 500} {
			t.Run(protocol+http.StatusText(status), func(t *testing.T) {
				account := probeTestAccount()
				rawBefore, _ := json.Marshal(account)
				upstream := &probeHTTP{status: status, body: "data: {\"type\":\"response.output_text.delta\",\"delta\":\"1 2 3\"}\n\ndata: {\"type\":\"response.completed\",\"response\":{\"output\":[]}}\n\n"}
				transport := &OpenAIProbeTransport{upstream: upstream}
				reply, err := transport.Call(context.Background(), account, protocol, "gpt-6-astra", "数字挑战")
				if status == 200 {
					require.NoError(t, err)
					require.Equal(t, "1 2 3", reply.Text)
				} else {
					require.Error(t, err)
				}
				require.Equal(t, status, reply.Status)
				rawAfter, _ := json.Marshal(account)
				require.JSONEq(t, string(rawBefore), string(rawAfter))
				require.Equal(t, "Bearer access", upstream.request.Header.Get("Authorization"))
				require.Equal(t, "chatgpt.com", upstream.request.URL.Host)
			})
		}
	}
}
func TestModelTraceStreamFailure(t *testing.T) {
	for _, body := range []string{"", "data: {\"type\":\"response.output_text.delta\",\"delta\":\"1 2\"}\n", "data: {\"type\":\"response.failed\"}\n"} {
		_, err := readProbeResponse(strings.NewReader(body))
		require.Error(t, err)
	}
}

func TestModelTraceTransportFailuresAndProxy(t *testing.T) {
	for _, protocol := range []string{"codex", "text"} {
		for _, failure := range []string{"network", "timeout", "interrupted"} {
			t.Run(protocol+failure, func(t *testing.T) {
				account := probeTestAccount()
				account.Proxy = &Proxy{Protocol: "http", Host: "127.0.0.1", Port: 18080}
				before, _ := json.Marshal(account)
				upstream := &probeHTTP{status: 200, body: "data: {\"type\":\"response.output_text.delta\",\"delta\":\"1 2\"}\n\n"}
				if failure == "network" {
					upstream.err = io.ErrUnexpectedEOF
				}
				if failure == "timeout" {
					upstream.err = context.DeadlineExceeded
				}
				transport := NewOpenAIProbeTransport(upstream, nil, nil)
				_, err := transport.Call(context.Background(), account, protocol, "gpt-6-astra", "数字挑战")
				require.Error(t, err)
				require.Equal(t, "http://127.0.0.1:18080", upstream.proxy)
				after, _ := json.Marshal(account)
				require.JSONEq(t, string(before), string(after))
			})
		}
	}
}

func TestModelTraceRejectsRemovedProtocol(t *testing.T) {
	upstream := &probeHTTP{}
	transport := NewOpenAIProbeTransport(upstream, nil, nil)
	_, err := transport.Call(context.Background(), probeTestAccount(), "bps", "alias", "数字挑战")
	require.Error(t, err)
	require.Nil(t, upstream.request)
}

func TestModelTraceCodexAntiProxyHeadersAndFingerprint(t *testing.T) {
	t.Run("off 模式携带一致的防反代协议头与稳定设备标识", func(t *testing.T) {
		account := probeTestAccount()
		before, _ := json.Marshal(account)
		upstream := &probeHTTP{
			status: 200,
			body:   "data: {\"type\":\"response.output_text.delta\",\"delta\":\"1 2 3\"}\n\ndata: {\"type\":\"response.completed\",\"response\":{\"output\":[]}}\n\n",
		}
		transport := NewOpenAIProbeTransport(upstream, nil, nil)

		_, err := transport.Call(context.Background(), account, "codex", "gpt-6.2-sol", "数字挑战")
		require.NoError(t, err)
		firstReq := upstream.request
		require.NotNil(t, firstReq)
		firstRaw, err := io.ReadAll(firstReq.Body)
		require.NoError(t, err)
		var firstBody map[string]any
		require.NoError(t, json.Unmarshal(firstRaw, &firstBody))

		// 不携带过时的 OpenAI-Beta: responses=experimental。
		require.Empty(t, firstReq.Header.Get("OpenAI-Beta"))
		// 携带真实 Codex 特性头、路由提示头、身份三元组与 ChatGPT 账号头。
		require.Equal(t, openAIRemoteCompactionV2Feature, firstReq.Header.Get("x-codex-beta-features"))
		require.Equal(t, "model=gpt-6.2-sol;tier=priority", firstReq.Header.Get("x-codex-routing-hint"))
		require.NotEmpty(t, firstReq.Header.Get("originator"))
		require.NotEmpty(t, firstReq.Header.Get("version"))
		require.NotEmpty(t, firstReq.Header.Get("user-agent"))
		require.Equal(t, "account-42", firstReq.Header.Get("chatgpt-account-id"))
		require.Equal(t, "You are Codex, an agent based on GPT-6", firstBody["instructions"])

		// 体头一致：installation_id / session_id / thread_id / window_id / turn_metadata。
		cm, ok := firstBody["client_metadata"].(map[string]any)
		require.True(t, ok)
		installID := firstReq.Header.Get("x-codex-installation-id")
		require.NotEmpty(t, installID)
		require.Equal(t, installID, cm["x-codex-installation-id"])
		sessionID := firstReq.Header.Get("session_id")
		require.NotEmpty(t, sessionID)
		require.Equal(t, sessionID, firstReq.Header.Get("conversation_id"))
		require.Equal(t, sessionID, firstReq.Header.Get("session-id"))
		require.Equal(t, sessionID, firstReq.Header.Get("thread-id"))
		require.Equal(t, sessionID, firstReq.Header.Get("x-client-request-id"))
		require.Equal(t, sessionID, cm["session_id"])
		require.Equal(t, sessionID, cm["thread_id"])
		require.Equal(t, sessionID, firstBody["prompt_cache_key"])
		require.Equal(t, sessionID+":0", firstReq.Header.Get("x-codex-window-id"))
		require.Equal(t, firstReq.Header.Get("x-codex-window-id"), cm["x-codex-window-id"])
		require.NotEmpty(t, firstReq.Header.Get(openAIWSTurnMetadataHeader))
		require.Equal(t, firstReq.Header.Get(openAIWSTurnMetadataHeader), cm[openAIWSTurnMetadataHeader])

		var turnMeta map[string]any
		require.NoError(t, json.Unmarshal([]byte(firstReq.Header.Get(openAIWSTurnMetadataHeader)), &turnMeta))
		require.Equal(t, installID, turnMeta["installation_id"])
		require.Equal(t, sessionID, turnMeta["session_id"])
		require.Equal(t, cm["turn_id"], turnMeta["turn_id"])

		// 同一账号再次探测时 installation_id 保持稳定，不每次制造新设备。
		_, err = transport.Call(context.Background(), account, "codex", "gpt-6.2-sol", "数字挑战")
		require.NoError(t, err)
		require.Equal(t, installID, upstream.request.Header.Get("x-codex-installation-id"))

		after, _ := json.Marshal(account)
		require.JSONEq(t, string(before), string(after))
	})

	t.Run("开启指纹收敛时探测复用账号级收敛指纹", func(t *testing.T) {
		account := probeTestAccount()
		seed := "11111111-2222-4333-8444-555555555555"
		account.Extra[codexFingerprintModeExtraKey] = string(codexFingerprintSession)
		account.Extra[codexFingerprintSeedExtraKey] = seed
		before, _ := json.Marshal(account)

		upstream := &probeHTTP{
			status: 200,
			body:   "data: {\"type\":\"response.output_text.delta\",\"delta\":\"1 2 3\"}\n\ndata: {\"type\":\"response.completed\",\"response\":{\"output\":[]}}\n\n",
		}
		transport := NewOpenAIProbeTransport(upstream, nil, nil)

		_, err := transport.Call(context.Background(), account, "codex", "gpt-6-astra", "数字挑战")
		require.NoError(t, err)
		req := upstream.request
		raw, err := io.ReadAll(req.Body)
		require.NoError(t, err)
		var body map[string]any
		require.NoError(t, json.Unmarshal(raw, &body))

		wantInstallID := resolveConvergedInstallationID(account, seed)
		wantSessionID := resolveConvergedSessionID(seed)
		cm := body["client_metadata"].(map[string]any)
		require.Equal(t, wantInstallID, req.Header.Get("x-codex-installation-id"))
		require.Equal(t, wantInstallID, cm["x-codex-installation-id"])
		require.Equal(t, wantSessionID, req.Header.Get("session_id"))
		require.Equal(t, wantSessionID, req.Header.Get("conversation_id"))
		require.Equal(t, wantSessionID, req.Header.Get("session-id"))
		require.Equal(t, wantSessionID, cm["session_id"])
		require.Equal(t, wantSessionID, body["prompt_cache_key"])
		require.Equal(t, req.Header.Get("thread-id"), cm["thread_id"])
		require.Equal(t, req.Header.Get("x-client-request-id"), cm["thread_id"])
		require.Equal(t, req.Header.Get("x-codex-window-id"), cm["x-codex-window-id"])
		require.Equal(t, req.Header.Get(openAIWSTurnMetadataHeader), cm[openAIWSTurnMetadataHeader])

		var turnMeta map[string]any
		require.NoError(t, json.Unmarshal([]byte(req.Header.Get(openAIWSTurnMetadataHeader)), &turnMeta))
		require.Equal(t, wantInstallID, turnMeta["installation_id"])
		require.Equal(t, wantSessionID, turnMeta["session_id"])
		require.Equal(t, cm["turn_id"], turnMeta["turn_id"])

		after, _ := json.Marshal(account)
		require.JSONEq(t, string(before), string(after))
	})
}

func TestModelTraceAPIKeyText(t *testing.T) {
	a := probeTestAccount()
	a.Type = AccountTypeAPIKey
	a.Credentials = map[string]any{"api_key": "bridge", "base_url": "https://example.org/v1"}
	upstream := &probeHTTP{status: 200, body: `data: {"type":"response.output_text.delta","delta":"大狗"}
data: {"type":"response.output_text.delta","delta":"叫！"}
data: {"type":"response.completed"}

`}
	transport := NewOpenAIProbeTransport(upstream, nil, &OpenAIGatewayService{})
	for _, p := range []string{"bps", "image"} {
		_, err := transport.Call(context.Background(), a, p, "gpt-6", "")
		require.Error(t, err)
		require.Nil(t, upstream.request)
	}
	reply, err := transport.Call(context.Background(), a, "text", "gpt-6", "叮咚鸡")
	require.NoError(t, err)
	require.Equal(t, "大狗叫！", reply.Text)
	req := upstream.request
	require.Equal(t, "https://example.org/v1/responses", req.URL.String())
	require.Equal(t, "Bearer bridge", req.Header.Get("Authorization"))
	raw, err := io.ReadAll(req.Body)
	require.NoError(t, err)
	require.Contains(t, string(raw), "叮咚鸡")
	require.NotContains(t, string(raw), "大狗叫")
}

func TestModelTraceTransportOverloadClassification(t *testing.T) {
	cases := []struct {
		name         string
		status       int
		body         string
		wantOverload bool
		wantErr      string
	}{
		{
			name:         "503空响应体为非overload",
			status:       http.StatusServiceUnavailable,
			body:         "",
			wantOverload: false,
			wantErr:      "HTTP 503",
		},
		{
			name:         "503代理并发满槽JSON为非overload",
			status:       http.StatusServiceUnavailable,
			body:         `{"error":{"code":"service_unavailable","message":"proxy concurrency limit reached"}}`,
			wantOverload: false,
			wantErr:      "HTTP 503",
		},
		{
			name:         "503网关排队HTML为非overload",
			status:       http.StatusServiceUnavailable,
			body:         `<html><body>503 Service Temporarily Unavailable</body></html>`,
			wantOverload: false,
			wantErr:      "HTTP 503",
		},
		{
			name:         "503携带server_is_overloaded为overload",
			status:       http.StatusServiceUnavailable,
			body:         `{"error":{"code":"server_is_overloaded","message":"please try again"}}`,
			wantOverload: true,
			wantErr:      "HTTP 503 (overloaded)",
		},
		{
			name:         "503携带overloaded_error code为overload",
			status:       http.StatusServiceUnavailable,
			body:         `{"error":{"code":"overloaded_error","message":"busy"}}`,
			wantOverload: true,
			wantErr:      "HTTP 503 (overloaded)",
		},
		{
			name:         "503携带overloaded_error type为overload",
			status:       http.StatusServiceUnavailable,
			body:         `{"error":{"type":"overloaded_error","message":"busy"}}`,
			wantOverload: true,
			wantErr:      "HTTP 503 (overloaded)",
		},
		{
			name:         "503携带overloaded code为overload",
			status:       http.StatusServiceUnavailable,
			body:         `{"error":{"code":"overloaded"}}`,
			wantOverload: true,
			wantErr:      "HTTP 503 (overloaded)",
		},
		{
			name:         "503携带slow_down为overload",
			status:       http.StatusServiceUnavailable,
			body:         `{"error":{"code":"slow_down","message":"please slow down"}}`,
			wantOverload: true,
			wantErr:      "HTTP 503 (overloaded)",
		},
		{
			name:         "503携带容量降载文案为overload",
			status:       http.StatusServiceUnavailable,
			body:         `{"error":{"message":"Our servers are currently overloaded. Please try again later."}}`,
			wantOverload: true,
			wantErr:      "HTTP 503 (overloaded)",
		},
		{
			name:         "503纯文本overloaded为overload",
			status:       http.StatusServiceUnavailable,
			body:         `Server is overloaded, retry later`,
			wantOverload: true,
			wantErr:      "HTTP 503 (overloaded)",
		},
		{
			name:         "503纯文本slow_down为overload",
			status:       http.StatusServiceUnavailable,
			body:         `slow_down`,
			wantOverload: true,
			wantErr:      "HTTP 503 (overloaded)",
		},
		{
			name:         "529空响应体仍为overload",
			status:       529,
			body:         "",
			wantOverload: true,
			wantErr:      "HTTP 529 (overloaded)",
		},
	}

	for _, protocol := range []string{"codex", "text"} {
		for _, tc := range cases {
			t.Run(protocol+"/"+tc.name, func(t *testing.T) {
				account := probeTestAccount()
				before, _ := json.Marshal(account)
				upstream := &probeHTTP{status: tc.status, body: tc.body}
				transport := NewOpenAIProbeTransport(upstream, nil, nil)

				reply, err := transport.Call(context.Background(), account, protocol, "gpt-6.3-astra", "叮咚鸡")
				require.EqualError(t, err, tc.wantErr)
				require.Equal(t, tc.status, reply.Status)
				require.Equal(t, tc.wantOverload, reply.Overload)

				after, _ := json.Marshal(account)
				require.JSONEq(t, string(before), string(after))
			})
		}
	}
}
