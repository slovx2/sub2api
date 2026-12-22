package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"time"

	infraerrors "github.com/Wei-Shaw/sub2api/internal/pkg/errors"
)

// ActiveTarget 用实际预期值比较，显式填写请求模型与留空含义相同。
func (s ModelTraceSettings) ActiveTarget(id int64, protocol, model string) (ModelTraceTarget, bool) {
	if s.Enabled && s.includesID(id) {
		for _, t := range s.TargetsFor(id) {
			if t.Protocol == protocol && t.Model == model {
				return t, true
			}
		}
	}
	return ModelTraceTarget{}, false
}

// modelTraceMinProbability 是计入匹配所需的置信度下限，最高概率必须严格大于它。
const modelTraceMinProbability = .6

// ModelTraceIsNonOverload503 判断本次探测失败是否仅由非 overload 的 HTTP 503 引起
// （例如上游代理并发满槽、网关排队）。此类瞬时 503 不代表模型不匹配或账号过载风控，
// 既不应自动关闭账号调度，也不应误清历史连续匹配态或推进文字探测确认状态；
// 一旦命中 overload（HTTP 529、样本标记 Overload 或错误命中 isOpenAIOAuthOverloadError），
// 均返回 false 并按既有失败口径关闭调度。
func ModelTraceIsNonOverload503(r ModelTraceResult) bool {
	if r.Status != "error" || len(r.Samples) == 0 {
		return false
	}
	if isOpenAIOAuthOverloadError(0, r.Error, nil) {
		return false
	}
	has503 := false
	for _, sample := range r.Samples {
		if sample.Overload || isOpenAIOAuthOverloadError(sample.HTTPStatus, sample.Error, nil) {
			return false
		}
		if sample.Error == "" {
			continue
		}
		if sample.HTTPStatus != http.StatusServiceUnavailable {
			return false
		}
		has503 = true
	}
	return has503
}

func ModelTraceVerdict(r ModelTraceResult, expected string) string {
	if r.Status == "pending" || ModelTraceIsNonOverload503(r) {
		return "unknown"
	}
	// 请求失败、样本不足等无法判定状态统一按不匹配处理。
	if r.Status != "success" {
		return "mismatched"
	}
	if r.Probability <= modelTraceMinProbability {
		return "unknown"
	}
	if r.Prediction == expected {
		return "matched"
	}
	return "mismatched"
}

// modelTraceAutoSchedule 沿用连续匹配的口径聚合一轮结果：任一目标不匹配、低置信度或无法判定（请求失败/样本不足）
// 即关闭调度，当前目标全部匹配才打开；缺少目标结果或仅遇非 overload 的 HTTP 503 时返回 nil，保持现状。
func modelTraceAutoSchedule(targets []ModelTraceTarget, round []ModelTraceResult) *bool {
	byKey := map[string]ModelTraceResult{}
	for _, r := range round {
		if r.Recheck {
			return nil
		}
		byKey[r.Protocol+"\x00"+r.Model] = r
	}
	matched := 0
	for _, t := range targets {
		r, ok := byKey[t.key()]
		if !ok || r.Status == "pending" || ModelTraceIsNonOverload503(r) {
			continue
		}
		if ModelTraceVerdict(r, t.ExpectedModel()) != "matched" {
			schedulable := false
			return &schedulable
		}
		matched++
	}
	if matched == 0 || matched != len(targets) {
		return nil
	}
	schedulable := true
	return &schedulable
}

// modelTraceCanOpen 排除被其它机制关闭、不应由探测重新打开的账号：BPS 403 停调需人工确认，
// error 状态必须保持不可调度，已过期账号会被过期任务再次暂停。
func modelTraceCanOpen(a *Account, now time.Time) bool {
	if a.Extra[ExcelBPS403DisabledAtKey] != nil || a.Status == StatusError {
		return false
	}
	return !a.AutoPauseOnExpired || a.ExpiresAt == nil || now.Before(*a.ExpiresAt)
}

// 无法判定（请求失败/样本不足）、低置信度和明确不匹配均等同于不匹配，中断连续匹配段；
// 待探测（pending）、待复测（Recheck）和非 overload 的 HTTP 503 不改动起点。
func ModelTraceNextMatchedSince(previous *time.Time, r ModelTraceResult, expected string) *time.Time {
	if r.Status == "pending" || r.Recheck || ModelTraceIsNonOverload503(r) {
		return previous
	}
	if ModelTraceVerdict(r, expected) != "matched" {
		return nil
	}
	if previous != nil {
		return previous
	}
	t := r.FinishedAt
	return &t
}

type ModelTraceProbeSnapshot struct {
	Target         ModelTraceTarget
	Generation     int64
	ConfirmedMatch *bool
	PendingMatch   *bool
	PendingAt      *time.Time
}

const (
	textProbeInterval   = 10 * time.Minute
	textRecheckInterval = 2 * time.Minute
)

// 只在定时任务中确认。首次和反向结果先记录一次，复测恢复原状态则撤销待确认；
// 非 overload 的 HTTP 503 保持历史确认态且不触发状态反转。
func (r *ModelTraceResult) confirmText(snapshot ModelTraceProbeSnapshot) {
	r.ConfirmedMatch = snapshot.ConfirmedMatch
	if ModelTraceIsNonOverload503(*r) {
		return
	}
	matched := ModelTraceVerdict(*r, modelTraceTextExpected) == "matched"
	if r.ConfirmedMatch != nil && *r.ConfirmedMatch == matched {
		return
	}
	if snapshot.PendingMatch != nil && *snapshot.PendingMatch == matched && snapshot.PendingAt != nil &&
		!r.StartedAt.Before(snapshot.PendingAt.Add(textRecheckInterval)) {
		r.ConfirmedMatch = &matched
		return
	}
	r.Recheck = true
}

type ModelTraceHistoryEntry struct {
	ModelTraceResult
	ID       int64  `json:"id"`
	Expected string `json:"expected_model"`
	Verdict  string `json:"verdict"`
}
type ModelTraceHistoryCursor struct {
	ID         int64     `json:"id"`
	FinishedAt time.Time `json:"finished_at"`
}
type ModelTraceHistoryQuery struct {
	AccountID int64
	Protocol  string
	Model     string
	Before    *ModelTraceHistoryCursor
}
type ModelTraceHistoryPage struct {
	Items      []ModelTraceHistoryEntry `json:"items"`
	NextCursor string                   `json:"next_cursor,omitempty"`
}

func ModelTraceEncodeCursor(entry ModelTraceHistoryEntry) string {
	raw, _ := json.Marshal(ModelTraceHistoryCursor{entry.ID, entry.FinishedAt})
	return base64.RawURLEncoding.EncodeToString(raw)
}

func (s *ModelTraceService) History(ctx context.Context, id int64, protocol, model, cursor string) (ModelTraceHistoryPage, error) {
	query := ModelTraceHistoryQuery{AccountID: id, Protocol: protocol, Model: strings.TrimSpace(model)}
	if id <= 0 || protocol != "" && protocol != "image" && !isValidModelTraceProtocol(protocol) || len(model) > 256 {
		return ModelTraceHistoryPage{}, infraerrors.BadRequest("INVALID_MODELTRACE_HISTORY", "探测历史筛选无效")
	}
	if cursor != "" {
		if len(cursor) > 512 {
			return ModelTraceHistoryPage{}, infraerrors.BadRequest("INVALID_MODELTRACE_CURSOR", "探测历史游标无效")
		}
		var before ModelTraceHistoryCursor
		raw, err := base64.RawURLEncoding.DecodeString(cursor)
		if err != nil || json.Unmarshal(raw, &before) != nil || before.ID <= 0 || before.FinishedAt.IsZero() {
			return ModelTraceHistoryPage{}, infraerrors.BadRequest("INVALID_MODELTRACE_CURSOR", "探测历史游标无效")
		}
		query.Before = &before
	}
	return s.repo.History(ctx, query)
}

func (s *ModelTraceService) maintainHistory(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		cleanupCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err := s.repo.PruneHistory(cleanupCtx)
		cancel()
		if err != nil && ctx.Err() == nil {
			slog.Warn("modeltrace_history_cleanup_failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
