//go:build unit

package service

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/pkg/openai"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestSyncCodexInstallationIDHeaderFromBody_OffModeBackfillsConsistentHeader(t *testing.T) {
	gin.SetMode(gin.TestMode)

	account := &Account{
		ID:       901,
		Platform: PlatformOpenAI,
		Type:     AccountTypeOAuth,
		Credentials: map[string]any{
			"chatgpt_account_id": "acct-p0",
			"chatgpt_user_id":    "user-p0",
		},
	}
	rawBody := []byte(`{"model":"gpt-6.2-sol","stream":true,"client_metadata":{"x-codex-installation-id":"client-install-raw","session_id":"sess-1","x-codex-turn-metadata":"{\"installation_id\":\"client-install-raw\"}"}}`)
	scopedBody, changed, err := applyCodexAccountIdentityClientMetadataRaw(rawBody, account, 77)
	require.NoError(t, err)
	require.True(t, changed)
	wantInstall := scopeCodexAccountIdentityValue(account, 77, "installation", "client-install-raw")

	// 模拟新版 Codex 指向自定义网关：不发顶层 x-codex-installation-id，仅发请求体 client_metadata 与 x-codex-exclude*
	makeCtx := func() *gin.Context {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		req := httptest.NewRequest(http.MethodPost, "/openai/v1/responses", strings.NewReader(string(scopedBody)))
		req.Header.Set("User-Agent", "codex_cli_rs/0.175.0 (Mac OS X 15.1.0; arm64) iTerm.app")
		req.Header.Set("originator", "codex_cli_rs")
		req.Header.Set("x-codex-exclude", "tools,usage.attribution")
		req.Header.Set("x-codex-exclude-stream-fields", "delta.sequence_number,reasoning.added.encrypted_content")
		c.Request = req
		c.Set("api_key", &APIKey{ID: 77})
		return c
	}

	svc := &OpenAIGatewayService{cfg: &config.Config{}}

	// 1. HTTP 非透传路径
	c1 := makeCtx()
	httpReq, err := svc.buildUpstreamRequest(context.Background(), c1, account, scopedBody, "tok-1", true, "", false)
	require.NoError(t, err)
	require.Equal(t, wantInstall, httpReq.Header.Get("x-codex-installation-id"))
	require.Equal(t, "tools,usage.attribution", httpReq.Header.Get("x-codex-exclude"))
	require.Equal(t, "delta.sequence_number,reasoning.added.encrypted_content", httpReq.Header.Get("x-codex-exclude-stream-fields"))

	// 2. HTTP 透传路径
	c2 := makeCtx()
	ptReq, err := svc.buildUpstreamRequestOpenAIPassthrough(context.Background(), c2, account, scopedBody, "tok-1")
	require.NoError(t, err)
	require.Equal(t, wantInstall, ptReq.Header.Get("x-codex-installation-id"))
	require.Equal(t, "tools,usage.attribution", ptReq.Header.Get("x-codex-exclude"))
	require.Equal(t, "delta.sequence_number,reasoning.added.encrypted_content", ptReq.Header.Get("x-codex-exclude-stream-fields"))

	// 3. WS 握手头路径
	c3 := makeCtx()
	wsHeaders, _, err := svc.buildOpenAIWSHeaders(
		context.Background(),
		c3,
		account,
		"tok-1",
		OpenAIWSProtocolDecision{Transport: OpenAIUpstreamTransportResponsesWebsocketV2},
		true,
		"",
		"",
		"",
		"gpt-6.2-sol",
		"",
	)
	require.NoError(t, err)
	syncCodexInstallationIDHeaderFromBody(wsHeaders, account, scopedBody)
	require.Equal(t, wantInstall, wsHeaders.Get("x-codex-installation-id"))
	require.Equal(t, "tools,usage.attribution", wsHeaders.Get("x-codex-exclude"))
	require.Equal(t, "delta.sequence_number,reasoning.added.encrypted_content", wsHeaders.Get("x-codex-exclude-stream-fields"))

	// 4. API Key 账号不回填 Codex 安装 ID 头
	apiKeyAccount := &Account{ID: 902, Platform: PlatformOpenAI, Type: AccountTypeAPIKey}
	apiHeaders := make(http.Header)
	syncCodexInstallationIDHeaderFromBody(apiHeaders, apiKeyAccount, scopedBody)
	require.Empty(t, apiHeaders.Get("x-codex-installation-id"))
}

func TestOpenAIWSConnPool_OffModeKeysInstallationAndExcludeHeaders(t *testing.T) {
	cfg := &config.Config{}
	cfg.Gateway.OpenAIWS.MaxConnsPerAccount = 4
	cfg.Gateway.OpenAIWS.MinIdlePerAccount = 0
	cfg.Gateway.OpenAIWS.MaxIdlePerAccount = 4

	pool := newOpenAIWSConnPool(cfg)
	dialer := &openAIWSCountingDialer{}
	pool.setClientDialerForTest(dialer)

	// 默认 off 模式账号（未开启指纹收敛）
	account := &Account{ID: 910, Platform: PlatformOpenAI, Type: AccountTypeOAuth}

	baseHeaders := http.Header{
		"X-Codex-Installation-Id":       {"install-a"},
		"X-Codex-Exclude":               {"tools,usage.attribution"},
		"X-Codex-Exclude-Stream-Fields": {"delta.sequence_number,reasoning.added.encrypted_content"},
	}
	first, err := pool.Acquire(context.Background(), openAIWSAcquireRequest{
		Account: account,
		WSURL:   "wss://example.com/backend-api/codex/responses",
		Headers: baseHeaders,
	})
	require.NoError(t, err)
	firstConnID := first.ConnID()
	first.Release()

	// 同 installation_id + 同 exclude（顺序不同）应复用同一连接
	sameReordered := http.Header{
		"X-Codex-Installation-Id":       {"install-a"},
		"X-Codex-Exclude":               {"usage.attribution, tools"},
		"X-Codex-Exclude-Stream-Fields": {"reasoning.added.encrypted_content, delta.sequence_number"},
	}
	reused, err := pool.Acquire(context.Background(), openAIWSAcquireRequest{
		Account: account,
		WSURL:   "wss://example.com/backend-api/codex/responses",
		Headers: sameReordered,
	})
	require.NoError(t, err)
	require.True(t, reused.Reused())
	require.Equal(t, firstConnID, reused.ConnID())
	reused.Release()

	// 不同 installation_id 在 off 模式下也不得复用同一连接
	diffInstall := baseHeaders.Clone()
	diffInstall.Set("X-Codex-Installation-Id", "install-b")
	second, err := pool.Acquire(context.Background(), openAIWSAcquireRequest{
		Account: account,
		WSURL:   "wss://example.com/backend-api/codex/responses",
		Headers: diffInstall,
	})
	require.NoError(t, err)
	require.False(t, second.Reused())
	require.NotEqual(t, firstConnID, second.ConnID())
	second.Release()

	// 不同 x-codex-exclude-stream-fields 不得复用同一连接
	diffExclude := baseHeaders.Clone()
	diffExclude.Del("X-Codex-Exclude-Stream-Fields")
	third, err := pool.Acquire(context.Background(), openAIWSAcquireRequest{
		Account: account,
		WSURL:   "wss://example.com/backend-api/codex/responses",
		Headers: diffExclude,
	})
	require.NoError(t, err)
	require.False(t, third.Reused())
	third.Release()
	require.Equal(t, 3, dialer.DialCount())
}

func TestRateLimitService_OpenAIRuntimeAuthDenialAndRequestAuthDenied(t *testing.T) {
	t.Run("401 runtime denial disables account without invalidating token", func(t *testing.T) {
		repo := &rateLimitAccountRepoStub{}
		invalidator := &tokenCacheInvalidatorRecorder{}
		svc := NewRateLimitService(repo, nil, &config.Config{}, nil, nil)
		svc.SetTokenCacheInvalidator(invalidator)
		account := &Account{
			ID:       921,
			Platform: PlatformOpenAI,
			Type:     AccountTypeOAuth,
			Credentials: map[string]any{
				"refresh_token": "rt-valid",
			},
		}
		headers := http.Header{
			"X-Openai-Authorization-Error": {"runtime_assertion_rejected"},
			"X-Error-Json":                 {base64.StdEncoding.EncodeToString([]byte(`{"error":{"code":"runtime_assertion_invalid"}}`))},
		}
		shouldDisable := svc.HandleUpstreamError(context.Background(), account, http.StatusUnauthorized, headers, []byte(`{"error":{"message":"bad assertion"}}`))
		require.True(t, shouldDisable)
		require.Empty(t, invalidator.accounts, "Runtime 终态拒绝不得触发 OAuth token 缓存失效/刷新风暴")
		require.Equal(t, 1, repo.setErrorCalls)
		require.Equal(t, 0, repo.tempCalls)
		require.Contains(t, repo.lastErrorMsg, "runtime_assertion_invalid")
		require.Contains(t, repo.lastErrorMsg, "runtime_assertion_rejected")
	})

	t.Run("403 runtime_instance_revoked disables account immediately", func(t *testing.T) {
		repo := &rateLimitAccountRepoStub{}
		svc := NewRateLimitService(repo, nil, &config.Config{}, nil, nil)
		account := &Account{ID: 922, Platform: PlatformOpenAI, Type: AccountTypeOAuth}
		headers := http.Header{"X-Openai-Authorization-Error": {"instance_revoked"}}
		shouldDisable := svc.HandleUpstreamError(
			context.Background(),
			account,
			http.StatusForbidden,
			headers,
			[]byte(`{"error":{"code":"runtime_instance_revoked","message":"instance revoked"}}`),
		)
		require.True(t, shouldDisable)
		require.Equal(t, 1, repo.setErrorCalls)
		require.Equal(t, 0, repo.tempCalls)
		require.Contains(t, repo.lastErrorMsg, "runtime_instance_revoked")
		require.Contains(t, repo.lastErrorMsg, "instance_revoked")
	})

	t.Run("403 request_authorization_denied records error code and auth header", func(t *testing.T) {
		repo := &rateLimitAccountRepoStub{}
		svc := NewRateLimitService(repo, nil, &config.Config{}, nil, nil)
		account := &Account{ID: 923, Platform: PlatformOpenAI, Type: AccountTypeOAuth}
		headers := http.Header{"X-Openai-Authorization-Error": {"policy_denied"}}
		shouldDisable := svc.HandleUpstreamError(
			context.Background(),
			account,
			http.StatusForbidden,
			headers,
			[]byte(`{"error":{"code":"request_authorization_denied","message":"denied by policy"}}`),
		)
		require.True(t, shouldDisable)
		require.Equal(t, 1, repo.setErrorCalls)
		require.Contains(t, repo.lastErrorMsg, "request_authorization_denied")
		require.Contains(t, repo.lastErrorMsg, "policy_denied")
	})
}

func TestCodexVersionAndGPT62BuiltinModels(t *testing.T) {
	require.Equal(t, "0.175.0", codexCLIVersion)
	require.Equal(t, 100, openAICodexVersionSyncPerPage)

	ids := openai.DefaultModelIDs()
	for _, want := range []string{"gpt-6.2-sol", "gpt-6.2-astra", "gpt-6.1-terra", "gpt-6.1-sol"} {
		require.Contains(t, ids, want)
		require.Equal(t, want, normalizeKnownOpenAICodexModel(want))
		require.Equal(t, want, normalizeKnownOpenAICodexModel(want+"-ultra"))
		require.Equal(t, 2.0, openAIModelFastPricingRatio(want))
		require.True(t, shouldAutoInjectPromptCacheKeyForCompat(want))
	}

	oauthAccount := &Account{Platform: PlatformOpenAI, Type: AccountTypeOAuth, Credentials: map[string]any{"base_url": "https://chatgpt.com/backend-api/codex"}}
	apiAccount := &Account{Platform: PlatformOpenAI, Type: AccountTypeAPIKey, Credentials: map[string]any{"base_url": "https://api.openai.com/v1"}}
	for _, model := range []string{"gpt-6.2-sol", "gpt-6.2-astra", "gpt-6.1-terra"} {
		oauthCaps := accountCodexToolCapabilities(oauthAccount, model)
		require.Equal(t, `true`, string(oauthCaps["use_responses_lite"]))
		require.Equal(t, `"code_mode_only"`, string(oauthCaps["tool_mode"]))

		apiCaps := accountCodexToolCapabilities(apiAccount, model)
		require.Equal(t, `false`, string(apiCaps["use_responses_lite"]))
	}
}
