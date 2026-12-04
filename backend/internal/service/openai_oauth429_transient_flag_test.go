//go:build unit

package service

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

var codexAtCapacityBody = []byte(`{"error":{"type":"rate_limit_error","message":"Codex is at capacity, please try again later"}}`)

func TestOpenAIOAuthTransient429FlagMarksCapacityButNotQuota(t *testing.T) {
	svc := &OpenAIGatewayService{}
	oauth := &Account{ID: 390, Platform: PlatformOpenAI, Type: AccountTypeOAuth}
	apiKey := &Account{ID: 391, Platform: PlatformOpenAI, Type: AccountTypeAPIKey}

	capacity := svc.newOpenAIAccountFailoverError(oauth, http.StatusTooManyRequests, http.Header{}, codexAtCapacityBody, "", false, false)
	require.True(t, capacity.OpenAIOAuthTransient429)
	require.True(t, capacity.RetryableOnSameAccount)
	require.False(t, capacity.SameAccountRetryDeadline.IsZero())

	quotaHeaders := http.Header{}
	quotaHeaders.Set("x-codex-primary-used-percent", "100")
	quotaHeaders.Set("x-codex-primary-reset-after-seconds", "604800")
	quotaHeaders.Set("x-codex-primary-window-minutes", "10080")
	quota := svc.newOpenAIAccountFailoverError(&Account{ID: 392, Platform: PlatformOpenAI, Type: AccountTypeOAuth}, http.StatusTooManyRequests, quotaHeaders, []byte(`{"error":{"type":"rate_limit_error","code":"rate_limit_exceeded"}}`), "", false, false)
	require.False(t, quota.OpenAIOAuthTransient429, "quota exhaustion keeps the rate-limit response")

	require.False(t, svc.newOpenAIAccountFailoverError(apiKey, http.StatusTooManyRequests, http.Header{}, codexAtCapacityBody, "", false, false).OpenAIOAuthTransient429)
	require.False(t, svc.newOpenAIAccountFailoverError(oauth, http.StatusServiceUnavailable, http.Header{}, codexAtCapacityBody, "", false, false).OpenAIOAuthTransient429)
	require.False(t, svc.newOpenAIAccountFailoverError(oauth, http.StatusTooManyRequests, http.Header{}, codexAtCapacityBody, "", true, false).OpenAIOAuthTransient429)
}

// 根因复现：同一账号上任意一次成功都会清掉 429 窗口起点，下一次 429 拿到一个新的、
// 更晚的截止时间。所以账号级窗口结束不了单个请求的重试，需要 handler 的每请求上限。
func TestOpenAIOAuth429WindowIsReopenedBySuccessOnSameAccount(t *testing.T) {
	svc := &OpenAIGatewayService{}
	account := &Account{ID: 390, Platform: PlatformOpenAI, Type: AccountTypeOAuth}
	svc.openaiOAuth429RetryStartedAt.Store(account.ID, time.Now().Add(-openAIOAuth429RetryWindow+time.Second))

	first := svc.newOpenAIAccountFailoverError(account, http.StatusTooManyRequests, http.Header{}, codexAtCapacityBody, "", false, false)
	require.WithinDuration(t, time.Now().Add(time.Second), first.SameAccountRetryDeadline, time.Second)

	svc.ReportOpenAIAccountScheduleResult(account, "gpt-6.1-sol", true, nil)

	second := svc.newOpenAIAccountFailoverError(account, http.StatusTooManyRequests, http.Header{}, codexAtCapacityBody, "", false, false)
	require.True(t, second.RetryableOnSameAccount)
	require.WithinDuration(t, time.Now().Add(openAIOAuth429RetryWindow), second.SameAccountRetryDeadline, time.Second)
	require.True(t, second.SameAccountRetryDeadline.After(first.SameAccountRetryDeadline))
}
