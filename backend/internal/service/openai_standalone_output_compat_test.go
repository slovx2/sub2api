package service

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

const thirdPartySub2APIStandalone400Body = `{"error":{"message":"function_call_output requires call_id on HTTP requests; continuation via previous_response_id is only supported on Responses WebSocket v2","type":"invalid_request_error"}}`

func newStandaloneCompatTestContext(body []byte, path string) (*gin.Context, *httptest.ResponseRecorder) {
	gin.SetMode(gin.TestMode)
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	if path == "" {
		path = "/v1/responses"
	}
	c.Request = httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Request.Header.Set("User-Agent", "Codex Desktop/0.174.0-alpha.17")
	return c, recorder
}

func newStandaloneCompatSSEResponse(responseID string, inputTokens, outputTokens int) *http.Response {
	sse := "event: response.output_text.delta\n" +
		`data: {"type":"response.output_text.delta","delta":"ok"}` + "\n\n" +
		"event: response.completed\n" +
		`data: {"type":"response.completed","response":{"id":"` + responseID + `","output":[],"usage":{"input_tokens":` + gjsonInt(inputTokens) + `,"output_tokens":` + gjsonInt(outputTokens) + `,"input_tokens_details":{"cached_tokens":0}}}}` + "\n\n"
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"text/event-stream"}, "x-request-id": []string{"req_sse_ok"}},
		Body:       io.NopCloser(strings.NewReader(sse)),
	}
}

func gjsonInt(v int) string {
	return string(bytes.TrimSpace([]byte(strings.ReplaceAll(strings.TrimSpace(gjson.Result{Type: gjson.Number, Num: float64(v)}.String()), ".0", ""))))
}

func TestOpenAIAPIKeyStandaloneOutputCompat_RetriesOnceOnThirdParty400(t *testing.T) {
	body := []byte(`{"model":"gpt-6.1-sol","stream":false,"tools":[{"type":"namespace","name":"codex_app","tools":[]}],"input":[` +
		`{"type":"message","role":"user","content":"previous summary after compaction"},` +
		`{"type":"function_call_output","id":"fco_evt_1","name":"external_event","namespace":"codex_app","output":"<event>a & b</event>"}` +
		`]}`)

	upstream := &httpUpstreamRecorder{responses: []*http.Response{
		newOpenAIRejectedFieldTestResponse(http.StatusBadRequest, thirdPartySub2APIStandalone400Body),
		newOpenAIRejectedFieldTestResponse(http.StatusOK, `{"id":"resp_retry_ok","output":[],"usage":{"input_tokens":120,"output_tokens":15,"input_tokens_details":{"cached_tokens":0}}}`),
	}}
	c, rec := newStandaloneCompatTestContext(body, "/v1/responses")

	result, err := newOpenAIRejectedFieldTestService(upstream).Forward(
		context.Background(),
		c,
		newOpenAIRejectedFieldTestAccount(),
		body,
	)

	require.NoError(t, err)
	require.NotNil(t, result)
	require.Equal(t, "resp_retry_ok", result.ResponseID)
	require.Equal(t, 120, result.Usage.InputTokens)
	require.Equal(t, 15, result.Usage.OutputTokens)
	require.Equal(t, http.StatusOK, rec.Code)

	require.Len(t, upstream.bodies, 2, "must try original body first and retry once")

	// Attempt 1 preserved native standalone function_call_output verbatim.
	require.Equal(t, "function_call_output", gjson.GetBytes(upstream.bodies[0], "input.1.type").String())
	require.Equal(t, "codex_app", gjson.GetBytes(upstream.bodies[0], "input.1.namespace").String())
	require.Equal(t, "external_event", gjson.GetBytes(upstream.bodies[0], "input.1.name").String())

	// Attempt 2 converted only the standalone item to a user message preserving namespace, name and output.
	require.Equal(t, "previous summary after compaction", gjson.GetBytes(upstream.bodies[1], "input.0.content").String())
	converted := gjson.GetBytes(upstream.bodies[1], "input.1")
	require.Equal(t, "message", converted.Get("type").String())
	require.Equal(t, "user", converted.Get("role").String())
	require.False(t, converted.Get("call_id").Exists())
	require.False(t, converted.Get("namespace").Exists())
	require.False(t, converted.Get("id").Exists())
	require.Equal(t, "input_text", converted.Get("content.0.type").String())
	text := converted.Get("content.0.text").String()
	require.Contains(t, text, "namespace=codex_app")
	require.Contains(t, text, "name=external_event")
	require.Contains(t, text, "<event>a & b</event>")
}

func TestOpenAIAPIKeyStandaloneOutputCompat_Normal200NotModified(t *testing.T) {
	body := []byte(`{"model":"gpt-6.1-sol","stream":false,"tools":[{"type":"namespace","name":"codex_app","tools":[]}],"input":[{"type":"function_call_output","name":"external_event","namespace":"codex_app","output":"native_ok"}]}`)
	upstream := &httpUpstreamRecorder{responses: []*http.Response{
		newOpenAIRejectedFieldTestResponse(http.StatusOK, `{"id":"resp_native_ok","output":[],"usage":{"input_tokens":10,"output_tokens":2,"input_tokens_details":{"cached_tokens":0}}}`),
	}}
	c, _ := newStandaloneCompatTestContext(body, "/v1/responses")

	result, err := newOpenAIRejectedFieldTestService(upstream).Forward(
		context.Background(),
		c,
		newOpenAIRejectedFieldTestAccount(),
		body,
	)

	require.NoError(t, err)
	require.NotNil(t, result)
	require.Len(t, upstream.bodies, 1)
	require.Equal(t, "function_call_output", gjson.GetBytes(upstream.bodies[0], "input.0.type").String())
	require.Equal(t, "codex_app", gjson.GetBytes(upstream.bodies[0], "input.0.namespace").String())
}

func TestOpenAIAPIKeyStandaloneOutputCompat_WorksWhenNamespaceStrippedWithoutNamespaceTool(t *testing.T) {
	// No top-level namespace tool declaration: stripOpenAIResponsesInputNamespaces
	// removes input.0.namespace before the first outbound call, yet the retry
	// must still recognize the genuine standalone item and retain its original namespace.
	body := []byte(`{"model":"gpt-6.1-sol","stream":false,"input":[{"type":"function_call_output","call_id":null,"name":"external_event","namespace":"codex_app","output":"after_compaction"}]}`)
	upstream := &httpUpstreamRecorder{responses: []*http.Response{
		newOpenAIRejectedFieldTestResponse(http.StatusBadRequest, thirdPartySub2APIStandalone400Body),
		newOpenAIRejectedFieldTestResponse(http.StatusOK, `{"id":"resp_stripped_ok","output":[],"usage":{"input_tokens":50,"output_tokens":5,"input_tokens_details":{"cached_tokens":0}}}`),
	}}
	c, _ := newStandaloneCompatTestContext(body, "/v1/responses")

	result, err := newOpenAIRejectedFieldTestService(upstream).Forward(
		context.Background(),
		c,
		newOpenAIRejectedFieldTestAccount(),
		body,
	)

	require.NoError(t, err)
	require.NotNil(t, result)
	require.Len(t, upstream.bodies, 2)
	require.False(t, gjson.GetBytes(upstream.bodies[0], "input.0.namespace").Exists())
	require.Equal(t, "message", gjson.GetBytes(upstream.bodies[1], "input.0.type").String())
	require.Equal(t, "user", gjson.GetBytes(upstream.bodies[1], "input.0.role").String())
	text := gjson.GetBytes(upstream.bodies[1], "input.0.content.0.text").String()
	require.Contains(t, text, "namespace=codex_app")
	require.Contains(t, text, "name=external_event")
	require.Contains(t, text, "after_compaction")
}

func TestOpenAIAPIKeyStandaloneOutputCompat_StreamingRetrySucceedsCleanly(t *testing.T) {
	body := []byte(`{"model":"gpt-6.1-sol","stream":true,"tools":[{"type":"namespace","name":"codex_app","tools":[]}],"input":[{"type":"function_call_output","name":"external_event","namespace":"codex_app","output":"stream_evt"}]}`)
	upstream := &httpUpstreamRecorder{responses: []*http.Response{
		newOpenAIRejectedFieldTestResponse(http.StatusBadRequest, thirdPartySub2APIStandalone400Body),
		newStandaloneCompatSSEResponse("resp_stream_ok", 200, 30),
	}}
	c, rec := newStandaloneCompatTestContext(body, "/v1/responses")

	result, err := newOpenAIRejectedFieldTestService(upstream).Forward(
		context.Background(),
		c,
		newOpenAIRejectedFieldTestAccount(),
		body,
	)

	require.NoError(t, err)
	require.NotNil(t, result)
	require.Equal(t, "resp_stream_ok", result.ResponseID)
	require.Equal(t, 200, result.Usage.InputTokens)
	require.Equal(t, 30, result.Usage.OutputTokens)
	require.NotNil(t, result.FirstTokenMs)
	require.Len(t, upstream.bodies, 2)
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Header().Get("Content-Type"), "text/event-stream")
	require.Contains(t, rec.Body.String(), "response.output_text.delta")
	require.NotContains(t, rec.Body.String(), "function_call_output requires call_id")
}

func TestOpenAIAPIKeyStandaloneOutputCompat_Second400StopsWithoutLoopOrUsage(t *testing.T) {
	body := []byte(`{"model":"gpt-6.1-sol","stream":false,"tools":[{"type":"namespace","name":"codex_app","tools":[]}],"input":[{"type":"function_call_output","name":"external_event","namespace":"codex_app","output":"evt"}]}`)
	upstream := &httpUpstreamRecorder{responses: []*http.Response{
		newOpenAIRejectedFieldTestResponse(http.StatusBadRequest, thirdPartySub2APIStandalone400Body),
		newOpenAIRejectedFieldTestResponse(http.StatusBadRequest, thirdPartySub2APIStandalone400Body),
		newOpenAIRejectedFieldTestResponse(http.StatusOK, `{"id":"must_not_reach","output":[],"usage":{"input_tokens":1,"output_tokens":1}}`),
	}}
	c, rec := newStandaloneCompatTestContext(body, "/v1/responses")

	result, err := newOpenAIRejectedFieldTestService(upstream).Forward(
		context.Background(),
		c,
		newOpenAIRejectedFieldTestAccount(),
		body,
	)

	require.Error(t, err)
	require.Nil(t, result, "failed retry must not return billable usage result")
	require.Len(t, upstream.bodies, 2, "must retry at most once")
	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Contains(t, rec.Body.String(), "function_call_output requires call_id")
}

func TestOpenAIAPIKeyStandaloneOutputCompat_PassthroughAPIKeyRetriesOnce(t *testing.T) {
	body := []byte(`{"model":"gpt-6.1-sol","stream":false,"tools":[{"type":"namespace","name":"codex_app","tools":[]}],"input":[{"type":"function_call_output","name":"external_event","namespace":"codex_app","output":"passthrough_evt"}]}`)
	account := newOpenAIRejectedFieldTestAccount()
	account.Extra["openai_passthrough"] = true

	upstream := &httpUpstreamRecorder{responses: []*http.Response{
		newOpenAIRejectedFieldTestResponse(http.StatusBadRequest, thirdPartySub2APIStandalone400Body),
		newOpenAIRejectedFieldTestResponse(http.StatusOK, `{"id":"resp_pt_ok","output":[],"usage":{"input_tokens":44,"output_tokens":6,"input_tokens_details":{"cached_tokens":0}}}`),
	}}
	c, rec := newStandaloneCompatTestContext(body, "/v1/responses")

	result, err := newOpenAIRejectedFieldTestService(upstream).Forward(
		context.Background(),
		c,
		account,
		body,
	)

	require.NoError(t, err)
	require.NotNil(t, result)
	require.Equal(t, "resp_pt_ok", result.ResponseID)
	require.Equal(t, 44, result.Usage.InputTokens)
	require.Equal(t, http.StatusOK, rec.Code)
	require.Len(t, upstream.bodies, 2)
	require.Equal(t, "message", gjson.GetBytes(upstream.bodies[1], "input.0.type").String())
	require.Contains(t, gjson.GetBytes(upstream.bodies[1], "input.0.content.0.text").String(), "passthrough_evt")
}

func TestOpenAIAPIKeyStandaloneOutputCompat_OAuthNeverRewritten(t *testing.T) {
	for _, passthrough := range []bool{false, true} {
		name := "non_passthrough"
		if passthrough {
			name = "passthrough"
		}
		t.Run(name, func(t *testing.T) {
			body := []byte(`{"model":"gpt-6.1-sol","instructions":"test","store":false,"stream":true,"input":[{"type":"function_call_output","id":"fco_oauth","name":"external_event","namespace":"codex_app","output":"oauth_evt"}]}`)
			account := newOpenAIOAuthNamespaceTestAccount()
			if passthrough {
				account.Extra = map[string]any{"openai_passthrough": true}
			}
			upstream := &httpUpstreamRecorder{responses: []*http.Response{
				newOpenAIRejectedFieldTestResponse(http.StatusBadRequest, thirdPartySub2APIStandalone400Body),
				newStandaloneCompatSSEResponse("must_not_reach", 1, 1),
			}}
			c, rec := newStandaloneCompatTestContext(body, "/v1/responses")

			result, err := newOpenAIRejectedFieldTestService(upstream).Forward(
				context.Background(),
				c,
				account,
				body,
			)

			require.Error(t, err)
			require.Nil(t, result)
			require.Len(t, upstream.bodies, 1, "OAuth account must never rewrite or retry standalone function_call_output")
			require.Equal(t, "function_call_output", gjson.GetBytes(upstream.bodies[0], "input.0.type").String())
			require.Equal(t, "codex_app", gjson.GetBytes(upstream.bodies[0], "input.0.namespace").String())
			require.Equal(t, http.StatusBadRequest, rec.Code)
		})
	}
}

func TestOpenAIAPIKeyStandaloneOutputCompat_ToolCallContextNotRewritten(t *testing.T) {
	body := []byte(`{"model":"gpt-6.1-sol","stream":false,"tools":[{"type":"namespace","name":"codex_app","tools":[]}],"input":[` +
		`{"type":"function_call","call_id":"call_1","name":"lookup","arguments":"{}"},` +
		`{"type":"function_call_output","call_id":"call_1","output":"result_1"},` +
		`{"type":"function_call_output","name":"external_event","namespace":"codex_app","output":"evt"}` +
		`]}`)
	upstream := &httpUpstreamRecorder{responses: []*http.Response{
		newOpenAIRejectedFieldTestResponse(http.StatusBadRequest, thirdPartySub2APIStandalone400Body),
		newOpenAIRejectedFieldTestResponse(http.StatusOK, `{"id":"must_not_reach","output":[]}`),
	}}
	c, rec := newStandaloneCompatTestContext(body, "/v1/responses")

	result, err := newOpenAIRejectedFieldTestService(upstream).Forward(
		context.Background(),
		c,
		newOpenAIRejectedFieldTestAccount(),
		body,
	)

	require.Error(t, err)
	require.Nil(t, result)
	require.Len(t, upstream.bodies, 1, "requests with tool call context must be forwarded untouched")
	require.Equal(t, "function_call_output", gjson.GetBytes(upstream.bodies[0], "input.2.type").String())
	require.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestOpenAIAPIKeyStandaloneOutputCompat_InvalidMissingCallIDNeverMasked(t *testing.T) {
	cases := []struct {
		name  string
		input string
	}{
		{
			name:  "missing_name_and_namespace",
			input: `[{"type":"function_call_output","output":"broken"}]`,
		},
		{
			name:  "missing_namespace",
			input: `[{"type":"function_call_output","name":"external_event","output":"broken"}]`,
		},
		{
			name:  "missing_name",
			input: `[{"type":"function_call_output","namespace":"codex_app","output":"broken"}]`,
		},
		{
			name:  "blank_namespace",
			input: `[{"type":"function_call_output","name":"external_event","namespace":"   ","output":"broken"}]`,
		},
		{
			name:  "empty_string_call_id_not_standalone",
			input: `[{"type":"function_call_output","call_id":"","name":"external_event","namespace":"codex_app","output":"broken"}]`,
		},
		{
			name:  "mixed_valid_standalone_and_invalid_missing_call_id",
			input: `[{"type":"function_call_output","name":"external_event","namespace":"codex_app","output":"ok"},{"type":"function_call_output","output":"broken"}]`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := []byte(`{"model":"gpt-6.1-sol","stream":false,"tools":[{"type":"namespace","name":"codex_app","tools":[]}],"input":` + tc.input + `}`)
			upstream := &httpUpstreamRecorder{responses: []*http.Response{
				newOpenAIRejectedFieldTestResponse(http.StatusBadRequest, thirdPartySub2APIStandalone400Body),
				newOpenAIRejectedFieldTestResponse(http.StatusOK, `{"id":"must_not_reach","output":[]}`),
			}}
			c, rec := newStandaloneCompatTestContext(body, "/v1/responses")

			result, err := newOpenAIRejectedFieldTestService(upstream).Forward(
				context.Background(),
				c,
				newOpenAIRejectedFieldTestAccount(),
				body,
			)

			require.Error(t, err)
			require.Nil(t, result)
			require.Len(t, upstream.bodies, 1, "invalid function_call_output must never trigger fallback rewrite")
			require.Equal(t, http.StatusBadRequest, rec.Code)
		})
	}
}

func TestOpenAIAPIKeyStandaloneOutputCompat_NonMatching400OrExcludedGuardsNotRetried(t *testing.T) {
	baseBody := []byte(`{"model":"gpt-6.1-sol","stream":false,"tools":[{"type":"namespace","name":"codex_app","tools":[]}],"input":[{"type":"function_call_output","name":"external_event","namespace":"codex_app","output":"evt"}]}`)

	cases := []struct {
		name         string
		path         string
		body         []byte
		statusCode   int
		responseBody string
	}{
		{
			name:         "different_invalid_request_error",
			path:         "/v1/responses",
			body:         baseBody,
			statusCode:   http.StatusBadRequest,
			responseBody: `{"error":{"message":"function_call_output requires item_reference ids matching each call_id on HTTP requests","type":"invalid_request_error"}}`,
		},
		{
			name:         "generic_400",
			path:         "/v1/responses",
			body:         baseBody,
			statusCode:   http.StatusBadRequest,
			responseBody: `{"error":{"message":"Invalid value for model","type":"invalid_request_error"}}`,
		},
		{
			name:         "with_previous_response_id",
			path:         "/v1/responses",
			body:         []byte(`{"model":"gpt-6.1-sol","stream":false,"previous_response_id":"resp_prev_1","tools":[{"type":"namespace","name":"codex_app","tools":[]}],"input":[{"type":"function_call_output","name":"external_event","namespace":"codex_app","output":"evt"}]}`),
			statusCode:   http.StatusBadRequest,
			responseBody: thirdPartySub2APIStandalone400Body,
		},
		{
			name:         "compact_path_excluded",
			path:         "/v1/responses/compact",
			body:         baseBody,
			statusCode:   http.StatusBadRequest,
			responseBody: thirdPartySub2APIStandalone400Body,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			upstream := &httpUpstreamRecorder{responses: []*http.Response{
				newOpenAIRejectedFieldTestResponse(tc.statusCode, tc.responseBody),
				newOpenAIRejectedFieldTestResponse(http.StatusOK, `{"id":"must_not_reach","output":[]}`),
			}}
			c, _ := newStandaloneCompatTestContext(tc.body, tc.path)

			result, err := newOpenAIRejectedFieldTestService(upstream).Forward(
				context.Background(),
				c,
				newOpenAIRejectedFieldTestAccount(),
				tc.body,
			)

			require.Error(t, err)
			require.Nil(t, result)
			require.Len(t, upstream.bodies, 1)
		})
	}
}

func TestNormalizeOpenAIAPIKeyStandaloneFunctionCallOutputRetryBody_OutputVariantsAndPreservation(t *testing.T) {
	account := newOpenAIRejectedFieldTestAccount()
	errResp := []byte(thirdPartySub2APIStandalone400Body)

	t.Run("multimodal_image_and_text_array_output", func(t *testing.T) {
		body := []byte(`{"model":"gpt-6.1-sol","input":[{"type":"function_call_output","name":"screenshot","namespace":"codex_app","output":[` +
			`{"type":"input_text","text":"captured view"},` +
			`{"type":"input_image","image_url":"data:image/png;base64,aGVsbG8=","detail":"high"},` +
			`{"type":"input_image","image_url":"data:image/png;base64,"},` +
			`{"type":"input_file","file_id":"file_123"}` +
			`]}]}`)
		retryBody, count, changed, err := normalizeOpenAIAPIKeyStandaloneFunctionCallOutputRetryBody(account, false, http.StatusBadRequest, body, errResp, nil)
		require.NoError(t, err)
		require.True(t, changed)
		require.Equal(t, 1, count)

		content := gjson.GetBytes(retryBody, "input.0.content")
		require.True(t, content.IsArray())
		require.Len(t, content.Array(), 4, "empty base64 image should be dropped while valid image/file/text survive")
		require.Equal(t, "input_text", content.Get("0.type").String())
		require.Equal(t, "[function_call_output namespace=codex_app name=screenshot]", content.Get("0.text").String())
		require.Equal(t, "input_text", content.Get("1.type").String())
		require.Equal(t, "captured view", content.Get("1.text").String())
		require.Equal(t, "input_image", content.Get("2.type").String())
		require.Equal(t, "data:image/png;base64,aGVsbG8=", content.Get("2.image_url").String())
		require.Equal(t, "high", content.Get("2.detail").String())
		require.Equal(t, "input_file", content.Get("3.type").String())
		require.Equal(t, "file_123", content.Get("3.file_id").String())
	})

	t.Run("plain_array_object_null_empty_and_multiple_items", func(t *testing.T) {
		body := []byte(`{"model":"gpt-6.1-sol","input":[` +
			`{"type":"item_reference","id":"call_paired"},` +
			`{"type":"function_call_output","call_id":"call_paired","output":"paired_must_stay"},` +
			`{"type":"function_call_output","name":"list_evt","namespace":"codex_app","output":["one","two",3]},` +
			`{"type":"function_call_output","call_id":null,"name":"obj_evt","namespace":"codex_tui","output":{"id":9007199254740993,"ok":true}},` +
			`{"type":"function_call_output","name":"empty_evt","namespace":"codex_app","output":""},` +
			`{"type":"function_call_output","name":"null_evt","namespace":"codex_app","output":null},` +
			`{"type":"function_call_output","name":"missing_out_evt","namespace":"codex_app"}` +
			`]}`)

		retryBody, count, changed, err := normalizeOpenAIAPIKeyStandaloneFunctionCallOutputRetryBody(account, false, http.StatusBadRequest, body, errResp, nil)
		require.NoError(t, err)
		require.True(t, changed)
		require.Equal(t, 5, count)

		// Paired output and item_reference remain completely untouched.
		require.Equal(t, "item_reference", gjson.GetBytes(retryBody, "input.0.type").String())
		require.Equal(t, "function_call_output", gjson.GetBytes(retryBody, "input.1.type").String())
		require.Equal(t, "call_paired", gjson.GetBytes(retryBody, "input.1.call_id").String())
		require.Equal(t, "paired_must_stay", gjson.GetBytes(retryBody, "input.1.output").String())

		// Plain array output serialized cleanly into input_text.
		require.Equal(t, "[function_call_output namespace=codex_app name=list_evt]\n[\"one\",\"two\",3]",
			gjson.GetBytes(retryBody, "input.2.content.0.text").String())

		// Object output preserves 64-bit integer precision.
		objText := gjson.GetBytes(retryBody, "input.3.content.0.text").String()
		require.Contains(t, objText, "[function_call_output namespace=codex_tui name=obj_evt]")
		require.Contains(t, objText, "9007199254740993")
		require.Contains(t, objText, `"ok":true`)

		// Empty string, null, and omitted output produce clean header-only input_text.
		require.Equal(t, "[function_call_output namespace=codex_app name=empty_evt]",
			gjson.GetBytes(retryBody, "input.4.content.0.text").String())
		require.Equal(t, "[function_call_output namespace=codex_app name=null_evt]",
			gjson.GetBytes(retryBody, "input.5.content.0.text").String())
		require.Equal(t, "[function_call_output namespace=codex_app name=missing_out_evt]",
			gjson.GetBytes(retryBody, "input.6.content.0.text").String())
	})
}
