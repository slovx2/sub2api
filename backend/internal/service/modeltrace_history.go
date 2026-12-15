package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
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

func ModelTraceVerdict(r ModelTraceResult, expected string) string {
	if r.Status == "pending" {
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
// 即关闭调度，当前目标全部匹配才打开；只有缺少目标结果时返回 nil，保持现状。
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
		if !ok || r.Status == "pending" {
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
// 仅待探测（pending）不改动起点。
func ModelTraceNextMatchedSince(previous *time.Time, r ModelTraceResult, expected string) *time.Time {
	if r.Status == "pending" || r.Recheck {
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

// 只在定时任务中确认。首次和反向结果先记录一次，复测恢复原状态则撤销待确认。
func (r *ModelTraceResult) confirmText(snapshot ModelTraceProbeSnapshot) {
	matched := ModelTraceVerdict(*r, modelTraceTextExpected) == "matched"
	r.ConfirmedMatch = snapshot.ConfirmedMatch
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
