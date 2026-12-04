//go:build unit

package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

// newOAuthTransient429Err 模拟一次 OpenAI OAuth 瞬时 429（例如 "Codex is at capacity"）：
// 每次上游失败都会重新生成截止时间，和线上一样。
func newOAuthTransient429Err(deadline time.Time) *service.UpstreamFailoverError {
	return &service.UpstreamFailoverError{
		StatusCode:               http.StatusTooManyRequests,
		ResponseBody:             []byte(`{"error":{"message":"Codex is at capacity, please try again later"}}`),
		RetryableOnSameAccount:   true,
		SameAccountRetryDeadline: deadline,
		SameAccountRetryDelay:    time.Nanosecond,
		OpenAIOAuthTransient429:  true,
	}
}

// 一直 429：同一个请求在同一个号上的重试次数有上限。
func TestOpenAIOAuth429SameAccountRetriesAreCappedPerRequest(t *testing.T) {
	deadline := time.Now().Add(2 * time.Minute)
	err := newOAuthTransient429Err(deadline)

	retries := 0
	for retryCount := 0; sameAccountRetryAllowed(err, retryCount, maxSameAccountRetries); retryCount++ {
		retries++
		require.LessOrEqual(t, retries, 1000, "retry loop must terminate")
	}
	require.Equal(t, maxDeadlineSameAccountRetries, retries)
	// 15 次 × 最长 8s 间隔 ≈ 2 分钟
	require.LessOrEqual(t, time.Duration(maxDeadlineSameAccountRetries)*8*time.Second, 2*time.Minute)
}

// 容量只是部分不足：账号上不断有其他请求成功，账号级窗口被反复重开（每次失败都带
// 一个新的、仍在未来的截止时间），单个请求在这个号上仍然在上限处停下并换号。
func TestOpenAIOAuth429CapHoldsWhenAccountWindowKeepsReopening(t *testing.T) {
	fs := NewFailoverState(3, true)
	mock := &mockTempUnscheduler{}
	const accountID = int64(390)

	sameAccountRetries := 0
	for i := 0; i < 1000 && fs.SwitchCount == 0; i++ {
		err := newOAuthTransient429Err(time.Now().Add(2 * time.Minute)) // 窗口被成功请求重开
		before := fs.SameAccountRetryCount[accountID]
		action := fs.HandleFailoverError(context.Background(), mock, accountID, "openai", maxSameAccountRetries, err)
		require.Equal(t, FailoverContinue, action)
		if fs.SameAccountRetryCount[accountID] > before {
			sameAccountRetries++
		}
	}

	require.Equal(t, maxDeadlineSameAccountRetries, sameAccountRetries)
	// 超过上限后换号：原号进入本请求的排除集，换号计数 +1
	require.Equal(t, 1, fs.SwitchCount)
	require.Contains(t, fs.FailedAccountIDs, accountID)
	// 瞬时 429 不触发临时封禁（TempUnschedule 只处理 400/502），不改账号调度
	require.Len(t, mock.calls, 1)
	require.Equal(t, http.StatusTooManyRequests, mock.calls[0].failoverErr.StatusCode)
}

// 换到新号后重新计数，每个号各自受上限约束；换号次数用完后耗尽。
func TestOpenAIOAuth429CapAppliesPerAccountThenExhausts(t *testing.T) {
	fs := NewFailoverState(1, false)
	mock := &mockTempUnscheduler{}

	run := func(accountID int64) FailoverAction {
		var action FailoverAction
		for i := 0; i < 1000; i++ {
			action = fs.HandleFailoverError(context.Background(), mock, accountID, "openai", maxSameAccountRetries, newOAuthTransient429Err(time.Now().Add(2*time.Minute)))
			if _, failed := fs.FailedAccountIDs[accountID]; failed {
				return action
			}
		}
		return action
	}

	require.Equal(t, FailoverContinue, run(371))
	require.Equal(t, maxDeadlineSameAccountRetries, fs.SameAccountRetryCount[371])
	require.Equal(t, FailoverExhausted, run(390))
	require.Equal(t, maxDeadlineSameAccountRetries, fs.SameAccountRetryCount[390])
}

// 没有号可换：容量不足按 503 + Retry-After 返回，而不是 429。
func TestOpenAIOAuthTransient429ExhaustionReturns503WithRetryAfter(t *testing.T) {
	gin.SetMode(gin.TestMode)

	t.Run("no upstream retry-after uses default", func(t *testing.T) {
		recorder := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(recorder)
		(&OpenAIGatewayHandler{}).handleFailoverExhausted(c, newOAuthTransient429Err(time.Now()), false)

		require.Equal(t, http.StatusServiceUnavailable, recorder.Code)
		require.Equal(t, openAIOAuthTransient429RetryAfter, recorder.Header().Get("Retry-After"))
		require.Equal(t, "server_error", gjson.Get(recorder.Body.String(), "error.type").String())
		require.Equal(t, openAIOAuthTransient429ClientMessage, gjson.Get(recorder.Body.String(), "error.message").String())
	})

	t.Run("upstream retry-after is preserved", func(t *testing.T) {
		recorder := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(recorder)
		err := newOAuthTransient429Err(time.Now())
		err.ResponseHeaders = http.Header{"Retry-After": []string{"7"}}
		(&OpenAIGatewayHandler{}).handleFailoverExhausted(c, err, false)

		require.Equal(t, http.StatusServiceUnavailable, recorder.Code)
		require.Equal(t, "7", recorder.Header().Get("Retry-After"))
	})

	t.Run("anthropic compat", func(t *testing.T) {
		recorder := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(recorder)
		(&OpenAIGatewayHandler{}).handleAnthropicFailoverExhausted(c, newOAuthTransient429Err(time.Now()), false)

		require.Equal(t, http.StatusServiceUnavailable, recorder.Code)
		require.Equal(t, openAIOAuthTransient429RetryAfter, recorder.Header().Get("Retry-After"))
		require.Equal(t, "api_error", gjson.Get(recorder.Body.String(), "error.type").String())
	})

	t.Run("quota 429 keeps rate limit response", func(t *testing.T) {
		recorder := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(recorder)
		(&OpenAIGatewayHandler{}).handleFailoverExhausted(c, &service.UpstreamFailoverError{
			StatusCode:      http.StatusTooManyRequests,
			ResponseHeaders: http.Header{"Retry-After": []string{"17"}},
		}, false)

		require.Equal(t, http.StatusTooManyRequests, recorder.Code)
		require.Equal(t, "17", recorder.Header().Get("Retry-After"))
	})
}
