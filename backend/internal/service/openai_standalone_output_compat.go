package service

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

const (
	openAIUpstreamStandaloneFunctionCallOutputErrorFragment = "function_call_output requires call_id on http requests"
	openAIStrippedStandaloneOutputsContextKey               = "openai_stripped_standalone_function_call_outputs"
)

type strippedStandaloneFunctionOutput struct {
	name      string
	namespace string
	outputRaw string
}

type standaloneFunctionCallOutputMatch struct {
	index     int
	itemStart int
	itemEnd   int
	raw       string
	namespace string
	name      string
}

func clearOpenAIStrippedStandaloneOutputs(c *gin.Context) {
	if c == nil {
		return
	}
	if _, exists := c.Get(openAIStrippedStandaloneOutputsContextKey); exists {
		c.Set(openAIStrippedStandaloneOutputsContextKey, []strippedStandaloneFunctionOutput(nil))
	}
}

func setOpenAIStrippedStandaloneOutputs(c *gin.Context, outputs []strippedStandaloneFunctionOutput) {
	if c != nil && len(outputs) > 0 {
		c.Set(openAIStrippedStandaloneOutputsContextKey, outputs)
	}
}

func openAIStrippedStandaloneOutputs(c *gin.Context) []strippedStandaloneFunctionOutput {
	if c == nil {
		return nil
	}
	value, ok := c.Get(openAIStrippedStandaloneOutputsContextKey)
	if !ok {
		return nil
	}
	outputs, _ := value.([]strippedStandaloneFunctionOutput)
	return outputs
}

// collectNamespacedStandaloneFunctionOutputs records namespaced standalone
// function_call_output items before stripOpenAIResponsesInputNamespaces deletes
// their namespace on API-key requests without namespace tool declarations.
func collectNamespacedStandaloneFunctionOutputs(body []byte) []strippedStandaloneFunctionOutput {
	if len(body) == 0 || !bytes.Contains(body, []byte(`"function_call_output"`)) {
		return nil
	}
	input := parseRawJSONView(body).Get("input")
	if !input.IsArray() {
		return nil
	}
	var outputs []strippedStandaloneFunctionOutput
	input.ForEach(func(_, item gjson.Result) bool {
		if !item.IsObject() || !isNamespacedStandaloneFunctionOutputBytes(item) {
			return true
		}
		outputs = append(outputs, strippedStandaloneFunctionOutput{
			name:      strings.TrimSpace(item.Get("name").String()),
			namespace: strings.TrimSpace(item.Get("namespace").String()),
			outputRaw: item.Get("output").Raw,
		})
		return true
	})
	return outputs
}

func isOpenAIUpstreamStandaloneFunctionCallOutputRejection(statusCode int, responseBody []byte) bool {
	if statusCode != http.StatusBadRequest || len(responseBody) == 0 {
		return false
	}
	msg := strings.ToLower(strings.TrimSpace(extractUpstreamErrorMessage(responseBody)))
	return strings.Contains(msg, openAIUpstreamStandaloneFunctionCallOutputErrorFragment)
}

// normalizeOpenAIAPIKeyStandaloneFunctionCallOutputRetryBody converts Codex
// namespaced standalone function_call_output items into user messages for a
// single compatibility retry when a third-party OpenAI API-key relay (such as
// an unpatched Sub2API upstream) rejects them with HTTP 400
// "function_call_output requires call_id on HTTP requests".
//
// Strict boundaries:
//   - Only applies to OpenAI API-key non-compact HTTP /v1/responses requests.
//   - Never touches OAuth accounts, requests with previous_response_id, or
//     requests carrying tool-call context.
//   - Never rewrites paired function_call_output items (with call_id) or truly
//     invalid tool outputs missing call_id without valid name + namespace
//     (matching 22584cecd's omitted/null call_id rule).
func normalizeOpenAIAPIKeyStandaloneFunctionCallOutputRetryBody(
	account *Account,
	compactPath bool,
	statusCode int,
	body []byte,
	responseBody []byte,
	strippedStandalone []strippedStandaloneFunctionOutput,
) ([]byte, int, bool, error) {
	if account == nil || !account.IsOpenAIApiKey() || compactPath {
		return nil, 0, false, nil
	}
	if !isOpenAIUpstreamStandaloneFunctionCallOutputRejection(statusCode, responseBody) {
		return nil, 0, false, nil
	}
	if len(body) == 0 || !bytes.Contains(body, []byte(`"function_call_output"`)) {
		return nil, 0, false, nil
	}
	if strings.TrimSpace(gjson.GetBytes(body, "previous_response_id").String()) != "" {
		return nil, 0, false, nil
	}

	input := gjson.GetBytes(body, "input")
	if !input.IsArray() {
		return nil, 0, false, nil
	}

	var matches []standaloneFunctionCallOutputMatch
	strippedCursor := 0
	ineligible := false
	itemIdx := 0

	input.ForEach(func(_, item gjson.Result) bool {
		idx := itemIdx
		itemIdx++
		if !item.IsObject() {
			return true
		}
		itemType := item.Get("type").String()
		if isCodexToolCallContextItemType(itemType) {
			if strings.TrimSpace(item.Get("call_id").String()) != "" {
				ineligible = true
				return false
			}
			return true
		}

		if namespace, name, ok := matchNamespacedStandaloneFunctionOutput(item, strippedStandalone, &strippedCursor); ok {
			itemStart := item.Index - input.Index
			itemEnd := itemStart + len(item.Raw)
			if item.Index < input.Index || itemStart < 0 || itemEnd > len(input.Raw) {
				ineligible = true
				return false
			}
			matches = append(matches, standaloneFunctionCallOutputMatch{
				index:     idx,
				itemStart: itemStart,
				itemEnd:   itemEnd,
				raw:       item.Raw,
				namespace: namespace,
				name:      name,
			})
			return true
		}

		if isCodexToolCallOutputItemType(itemType) {
			if gjsonNonEmptyString(item.Get("call_id")) == "" {
				// Truly invalid tool output (missing/empty call_id without valid
				// standalone name+namespace): never mask or rewrite the request.
				ineligible = true
				return false
			}
		}
		return true
	})

	if ineligible || len(matches) == 0 {
		return nil, 0, false, nil
	}

	var rebuilt bytes.Buffer
	rebuilt.Grow(len(input.Raw) + len(matches)*128)
	copyFrom := 0
	for _, match := range matches {
		if match.itemStart < copyFrom {
			return nil, 0, false, nil
		}
		replacement, err := buildStandaloneFunctionCallOutputUserMessageJSON(match.raw, match.namespace, match.name)
		if err != nil {
			return nil, 0, false, fmt.Errorf("convert standalone function_call_output at input[%d]: %w", match.index, err)
		}
		_, _ = rebuilt.WriteString(input.Raw[copyFrom:match.itemStart])
		_, _ = rebuilt.Write(replacement)
		copyFrom = match.itemEnd
	}
	_, _ = rebuilt.WriteString(input.Raw[copyFrom:])

	rewritten, err := sjson.SetRawBytes(body, "input", rebuilt.Bytes())
	if err != nil {
		return nil, 0, false, fmt.Errorf("replace OpenAI input for standalone function_call_output compat: %w", err)
	}
	return rewritten, len(matches), true, nil
}

func matchNamespacedStandaloneFunctionOutput(
	item gjson.Result,
	strippedStandalone []strippedStandaloneFunctionOutput,
	strippedCursor *int,
) (namespace string, name string, matched bool) {
	if isNamespacedStandaloneFunctionOutputBytes(item) {
		return strings.TrimSpace(item.Get("namespace").String()), strings.TrimSpace(item.Get("name").String()), true
	}
	if len(strippedStandalone) == 0 || strippedCursor == nil || *strippedCursor >= len(strippedStandalone) {
		return "", "", false
	}
	if item.Get("type").String() != "function_call_output" {
		return "", "", false
	}
	if item.Get("call_id").Type != gjson.Null {
		return "", "", false
	}
	if gjsonNonEmptyString(item.Get("namespace")) != "" {
		return "", "", false
	}
	itemName := gjsonNonEmptyString(item.Get("name"))
	if itemName == "" {
		return "", "", false
	}
	outputRaw := item.Get("output").Raw
	for i := *strippedCursor; i < len(strippedStandalone); i++ {
		if strippedStandalone[i].name == itemName && strippedStandalone[i].outputRaw == outputRaw {
			*strippedCursor = i + 1
			return strippedStandalone[i].namespace, itemName, true
		}
	}
	return "", "", false
}

func buildStandaloneFunctionCallOutputUserMessageJSON(itemRaw, namespace, name string) ([]byte, error) {
	decoder := json.NewDecoder(strings.NewReader(itemRaw))
	decoder.UseNumber()
	var item map[string]any
	if err := decoder.Decode(&item); err != nil {
		return nil, fmt.Errorf("decode standalone function_call_output item: %w", err)
	}
	content, err := buildStandaloneFunctionCallOutputMessageContent(namespace, name, item["output"])
	if err != nil {
		return nil, err
	}
	msg := map[string]any{
		"type":    "message",
		"role":    "user",
		"content": content,
	}
	return marshalOpenAIUpstreamJSON(msg)
}

func buildStandaloneFunctionCallOutputMessageContent(namespace, name string, output any) ([]any, error) {
	header := fmt.Sprintf("[function_call_output namespace=%s name=%s]", namespace, name)
	if output == nil {
		return []any{map[string]any{"type": "input_text", "text": header}}, nil
	}

	switch value := output.(type) {
	case string:
		text := header
		if value != "" {
			text = header + "\n" + value
		}
		return []any{map[string]any{"type": "input_text", "text": text}}, nil
	case []any:
		if hasStructuredStandaloneOutputContentPart(value) {
			parts := make([]any, 0, len(value)+1)
			parts = append(parts, map[string]any{"type": "input_text", "text": header})
			for _, elem := range value {
				part, ok, err := convertStandaloneOutputContentPart(elem)
				if err != nil {
					return nil, err
				}
				if ok {
					parts = append(parts, part)
				}
			}
			return parts, nil
		}
		encoded, err := marshalOpenAIUpstreamJSON(value)
		if err != nil {
			return nil, fmt.Errorf("encode standalone array output: %w", err)
		}
		return []any{map[string]any{"type": "input_text", "text": header + "\n" + string(encoded)}}, nil
	default:
		encoded, err := marshalOpenAIUpstreamJSON(value)
		if err != nil {
			return nil, fmt.Errorf("encode standalone output: %w", err)
		}
		return []any{map[string]any{"type": "input_text", "text": header + "\n" + string(encoded)}}, nil
	}
}

func hasStructuredStandaloneOutputContentPart(items []any) bool {
	for _, elem := range items {
		partMap, ok := elem.(map[string]any)
		if !ok {
			continue
		}
		partType, _ := partMap["type"].(string)
		switch strings.TrimSpace(partType) {
		case "input_text", "input_image", "input_file":
			return true
		}
	}
	return false
}

func convertStandaloneOutputContentPart(elem any) (any, bool, error) {
	if elem == nil {
		return nil, false, nil
	}
	switch value := elem.(type) {
	case string:
		return map[string]any{"type": "input_text", "text": value}, true, nil
	case map[string]any:
		partType, _ := value["type"].(string)
		switch strings.TrimSpace(partType) {
		case "input_text":
			if text, ok := value["text"].(string); ok {
				return map[string]any{"type": "input_text", "text": text}, true, nil
			}
		case "input_image":
			if shouldDropEmptyBase64InputImagePart(value) {
				return nil, false, nil
			}
			if hasNonEmptyString(value["image_url"]) || hasNonEmptyString(value["file_id"]) {
				return cloneShallowStringAnyMap(value), true, nil
			}
		case "input_file":
			if hasNonEmptyString(value["file_id"]) || hasNonEmptyString(value["file_data"]) || hasNonEmptyString(value["file_url"]) {
				return cloneShallowStringAnyMap(value), true, nil
			}
		}
		encoded, err := marshalOpenAIUpstreamJSON(value)
		if err != nil {
			return nil, false, fmt.Errorf("encode standalone output content item: %w", err)
		}
		return map[string]any{"type": "input_text", "text": string(encoded)}, true, nil
	default:
		encoded, err := marshalOpenAIUpstreamJSON(value)
		if err != nil {
			return nil, false, fmt.Errorf("encode standalone output array item: %w", err)
		}
		return map[string]any{"type": "input_text", "text": string(encoded)}, true, nil
	}
}

func cloneShallowStringAnyMap(src map[string]any) map[string]any {
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}
