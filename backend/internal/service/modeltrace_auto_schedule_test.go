package service

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/modeltrace"
	"github.com/Wei-Shaw/sub2api/internal/pkg/tlsfingerprint"
	"github.com/stretchr/testify/require"
)

// modelTraceConfidentReplies 取评分夹具中一组高置信度的真实输出，使整轮探测得到稳定的识别结果。
func modelTraceConfidentReplies(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile("../pkg/modeltrace/parity_fixture.json")
	require.NoError(t, err)
	var fixtures []struct {
		Outputs    []modeltrace.Output    `json:"outputs"`
		Candidates []modeltrace.Candidate `json:"candidates"`
	}
	require.NoError(t, json.Unmarshal(raw, &fixtures))
	for _, f := range fixtures {
		if len(f.Outputs) == 3 && f.Candidates[0].Probability > .99 {
			return []string{f.Outputs[0].Text, f.Outputs[1].Text, f.Outputs[2].Text}
		}
	}
	t.Fatal("夹具中没有高置信度样本")
	return nil
}

func modelTraceScored(protocol, model, prediction string, probability float64) ModelTraceResult {
	return ModelTraceResult{AccountID: 42, Protocol: protocol, Model: model, Status: "success", Prediction: prediction, Probability: probability}
}

func modelTraceFailed(protocol, model string) ModelTraceResult {
	return ModelTraceResult{AccountID: 42, Protocol: protocol, Model: model, Status: "error", Error: "HTTP 429"}
}

func TestModelTraceAutoScheduleDecision(t *testing.T) {
	targets := []ModelTraceTarget{{Protocol: "codex", Model: "a"}, {Protocol: "codex", Model: "b", Expected: "c"}}
	matchA, matchB := modelTraceScored("codex", "a", "a", .99), modelTraceScored("codex", "b", "c", .61)
	on, off := true, false
	for _, tc := range []struct {
		name    string
		targets []ModelTraceTarget
		round   []ModelTraceResult
		want    *bool
	}{
		{"全部匹配", targets, []ModelTraceResult{matchA, matchB}, &on},
		{"明确不匹配", targets, []ModelTraceResult{matchA, modelTraceScored("codex", "b", "other", .99)}, &off},
		{"低置信度", targets, []ModelTraceResult{matchA, modelTraceScored("codex", "b", "c", .6)}, &off},
		{"仅失败", targets, []ModelTraceResult{modelTraceFailed("codex", "a"), modelTraceFailed("codex", "b")}, &off},
		{"匹配与失败", targets, []ModelTraceResult{matchA, modelTraceFailed("codex", "b")}, &off},
		{"失败与不匹配", targets, []ModelTraceResult{modelTraceFailed("codex", "a"), modelTraceScored("codex", "b", "other", .99)}, &off},
		{"缺少目标结果", targets, []ModelTraceResult{matchA}, nil},
		{"空轮次", targets, nil, nil},
		{"没有目标", nil, []ModelTraceResult{matchA}, nil},
		// 轮次中途修改预期：按当前预期重新比较，而不是探测开始时的预期。
		{"按当前预期判定", []ModelTraceTarget{{Protocol: "codex", Model: "a", Expected: "z"}}, []ModelTraceResult{matchA}, &off},
		// 轮次中途删除目标：已不在配置内的结果不参与判定。
		{"忽略已删除目标", targets[:1], []ModelTraceResult{matchA, modelTraceScored("codex", "b", "other", .99)}, &on},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, modelTraceAutoSchedule(tc.targets, tc.round))
		})
	}
}

func TestModelTraceCanOpen(t *testing.T) {
	now := time.Now()
	past, future := now.Add(-time.Minute), now.Add(time.Minute)
	for _, tc := range []struct {
		name   string
		mutate func(*Account)
		want   bool
	}{
		{"正常账号", func(*Account) {}, true},
		{"BPS 403 标记", func(a *Account) { a.Extra[ExcelBPS403DisabledAtKey] = now.UTC().Format(time.RFC3339) }, false},
		{"error 状态", func(a *Account) { a.Status = StatusError }, false},
		{"已过期且自动暂停", func(a *Account) { a.AutoPauseOnExpired, a.ExpiresAt = true, &past }, false},
		{"已过期但不自动暂停", func(a *Account) { a.ExpiresAt = &past }, true},
		{"未过期", func(a *Account) { a.AutoPauseOnExpired, a.ExpiresAt = true, &future }, true},
		{"disabled 状态", func(a *Account) { a.Status = StatusDisabled }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := probeTestAccount()
			tc.mutate(a)
			require.Equal(t, tc.want, modelTraceCanOpen(a, now))
		})
	}
}

func TestModelTraceApplyAutoSchedule(t *testing.T) {
	const model = "gpt-6-astra"
	matched := []ModelTraceResult{modelTraceScored("codex", model, model, .99)}
	mismatched := []ModelTraceResult{modelTraceScored("codex", model, "other", .99)}
	failed := []ModelTraceResult{modelTraceFailed("codex", model)}
	for _, tc := range []struct {
		name   string
		mutate func(*Account, *ModelTraceSettings)
		round  []ModelTraceResult
		before bool
		writes []bool
	}{
		{"全部匹配打开调度", nil, matched, false, []bool{true}},
		{"评分不符关闭调度", nil, mismatched, true, []bool{false}},
		{"请求失败保持关闭", nil, failed, false, nil},
		{"请求失败关闭调度", nil, failed, true, []bool{false}},
		{"状态已一致不写入", nil, matched, true, nil},
		{"未勾选开关", func(_ *Account, cfg *ModelTraceSettings) { cfg.AutoScheduleAccountIDs = []int64{} }, mismatched, true, nil},
		{"勾选但未纳入探测", func(a *Account, cfg *ModelTraceSettings) {
			cfg.AccountMode, cfg.AccountIDs = "selected", []int64{a.ID + 1}
		}, mismatched, true, nil},
		{"功能停用", func(_ *Account, cfg *ModelTraceSettings) { cfg.Enabled = false }, mismatched, true, nil},
		{"轮次结束时按最新预期", func(_ *Account, cfg *ModelTraceSettings) { cfg.Targets[0].Expected = "other" }, matched, true, []bool{false}},
		{"BPS 403 标记不打开", func(a *Account, _ *ModelTraceSettings) {
			a.Extra[ExcelBPS403DisabledAtKey] = time.Now().UTC().Format(time.RFC3339)
		}, matched, false, nil},
		{"BPS 403 标记仍可关闭", func(a *Account, _ *ModelTraceSettings) {
			a.Extra[ExcelBPS403DisabledAtKey] = time.Now().UTC().Format(time.RFC3339)
		}, mismatched, true, []bool{false}},
		{"error 状态不打开", func(a *Account, _ *ModelTraceSettings) { a.Status = StatusError }, matched, false, nil},
		{"已过期自动暂停不打开", func(a *Account, _ *ModelTraceSettings) {
			expired := time.Now().Add(-time.Minute)
			a.AutoPauseOnExpired, a.ExpiresAt = true, &expired
		}, matched, false, nil},
		{"不可探测账号不写入", func(a *Account, _ *ModelTraceSettings) { a.Type = AccountTypeSetupToken }, mismatched, true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := *probeTestAccount()
			a.Schedulable = tc.before
			svc, _, cfg := modelTraceReviewService(t, a)
			reader, ok := svc.accounts.(*modelTraceMultiAccounts)
			require.True(t, ok)
			cfg.AutoScheduleAccountIDs = []int64{a.ID}
			if tc.mutate != nil {
				tc.mutate(&reader.accounts[0], &cfg)
			}
			require.NoError(t, svc.settings.SaveModelTraceSettings(context.Background(), cfg))
			svc.applyAutoSchedule(context.Background(), a.ID, tc.round)
			require.Equal(t, tc.writes, reader.schedules)
			want := tc.before
			if len(tc.writes) > 0 {
				want = tc.writes[0]
			}
			require.Equal(t, want, reader.accounts[0].Schedulable)
		})
	}
}

type modelTraceSummaryRepo struct{ ModelTraceRepository }

func (modelTraceSummaryRepo) Latest(context.Context, []int64) (map[int64][]ModelTraceResult, error) {
	return nil, nil
}
func (modelTraceSummaryRepo) States(context.Context, []int64) (map[int64]ModelTraceState, error) {
	return nil, nil
}

func TestModelTraceSummaryAutoSchedule(t *testing.T) {
	a, b := *probeTestAccount(), *probeTestAccount()
	b.ID++
	svc, _, cfg := modelTraceReviewService(t, a, b)
	svc.repo = modelTraceSummaryRepo{}
	summaries := func() map[int64]*ModelTraceSummary {
		t.Helper()
		require.NoError(t, svc.settings.SaveModelTraceSettings(context.Background(), cfg))
		out, err := svc.Summaries(context.Background(), []Account{a, b})
		require.NoError(t, err)
		return out
	}
	cfg.AutoScheduleAccountIDs = []int64{a.ID}
	out := summaries()
	require.True(t, out[a.ID].AutoSchedule)
	require.False(t, out[b.ID].AutoSchedule)
	// 勾选但未纳入探测：不生效，也不产生摘要。
	cfg.AccountMode, cfg.AccountIDs = "selected", []int64{b.ID}
	out = summaries()
	require.NotContains(t, out, a.ID)
	require.False(t, out[b.ID].AutoSchedule)
	cfg.AccountMode, cfg.Enabled = "all", false
	require.False(t, summaries()[a.ID].AutoSchedule)
}

// 整轮经调度循环执行：匹配后打开，预期变化后的下一轮关闭，请求失败的轮次不改写。
func TestModelTraceAutoScheduleFollowsCompletedRounds(t *testing.T) {
	a := *probeTestAccount()
	a.Schedulable = false
	svc, repo, cfg := modelTraceReviewService(t, a)
	reader, ok := svc.accounts.(*modelTraceMultiAccounts)
	require.True(t, ok)
	replies := modelTraceConfidentReplies(t)
	var failing atomic.Bool
	svc.caller = modelTraceCallerFunc(func(_ context.Context, _ *Account, _, _, prompt string) (ProbeReply, error) {
		if failing.Load() {
			return ProbeReply{Status: 403}, fmt.Errorf("HTTP 403")
		}
		for i, challenge := range modeltrace.Challenges {
			if challenge.Prompt == prompt {
				return ProbeReply{Text: replies[i%len(replies)], Status: 200}, nil
			}
		}
		return ProbeReply{}, fmt.Errorf("未知挑战")
	})
	scored := svc.probe(context.Background(), a.ID, cfg.Targets[0])
	require.Equal(t, "success", scored.Status)
	require.Greater(t, scored.Probability, modelTraceMinProbability)
	cfg.Targets[0].Expected = scored.Prediction
	cfg.AutoScheduleAccountIDs = []int64{a.ID}
	require.NoError(t, svc.settings.SaveModelTraceSettings(context.Background(), cfg))

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); svc.lead(ctx, modelTraceTestLease{}, cfg) }()
	t.Cleanup(func() { cancel(); <-done })
	// 结果保存先于调度写入，调度写入先于 Finish；等到本轮收尾再读取账号。
	settle := func(rounds int) (bool, []bool) {
		t.Helper()
		require.Eventually(t, func() bool {
			repo.mu.Lock()
			defer repo.mu.Unlock()
			return len(repo.saved) == rounds && !repo.states[a.ID].Running
		}, 2*time.Second, time.Millisecond)
		reader.mu.Lock()
		defer reader.mu.Unlock()
		return reader.accounts[0].Schedulable, append([]bool{}, reader.schedules...)
	}
	rerun := func() {
		t.Helper()
		queued, err := svc.RunNow(ctx)
		require.NoError(t, err)
		require.Equal(t, 1, queued.Accepted)
	}
	schedulable, writes := settle(1)
	require.True(t, schedulable)
	require.Equal(t, []bool{true}, writes)

	// 请求失败（无法判定）等同于不匹配，自动关闭调度。
	failing.Store(true)
	rerun()
	schedulable, writes = settle(2)
	require.False(t, schedulable)
	require.Equal(t, []bool{true, false}, writes)

	// 恢复匹配后重新打开调度。
	failing.Store(false)
	rerun()
	schedulable, writes = settle(3)
	require.True(t, schedulable)
	require.Equal(t, []bool{true, false, true}, writes)

	// 仅修改预期不打断轮次；下一轮按新预期判定为不匹配并关闭。
	cfg.Targets[0].Expected = "other"
	require.NoError(t, svc.settings.SaveModelTraceSettings(ctx, cfg))
	rerun()
	schedulable, writes = settle(4)
	require.False(t, schedulable)
	require.Equal(t, []bool{true, false, true, false}, writes)
}

func TestModelTraceTextProbeSingleRequestAndAutoSchedule(t *testing.T) {
	a := *probeTestAccount()
	a.Type = AccountTypeAPIKey
	svc, _, _ := modelTraceReviewService(t, a)
	target := ModelTraceTarget{Protocol: "text", Model: "gpt-6.3-astra"}
	for _, tc := range []struct {
		text    string
		err     error
		matched bool
	}{
		{"好的，大狗叫！", nil, true}, {"大狗 叫", nil, false}, {"", nil, false}, {"大狗叫", fmt.Errorf("HTTP 403"), false},
	} {
		calls := 0
		svc.caller = modelTraceCallerFunc(func(_ context.Context, _ *Account, protocol, model, prompt string) (ProbeReply, error) {
			calls++
			require.Equal(t, "text", protocol)
			require.Equal(t, "叮咚鸡", prompt)
			return ProbeReply{Text: tc.text, UpstreamModel: model}, tc.err
		})
		res := svc.probe(context.Background(), a.ID, target)
		require.Equal(t, 1, calls)
		require.Equal(t, tc.matched, res.Status == "success")
		if tc.err != nil || tc.matched {
			require.Nil(t, res.ActualReply)
		} else {
			require.Equal(t, &tc.text, res.ActualReply)
		}
		require.Equal(t, tc.matched, ModelTraceVerdict(res, target.ExpectedModel()) == "matched")
		require.Equal(t, &tc.matched, modelTraceAutoSchedule([]ModelTraceTarget{target}, []ModelTraceResult{res}))
	}
}

func TestModelTraceManualTextDoesNotScheduleOrPersist(t *testing.T) {
	ctx := context.Background()
	a := *probeTestAccount()
	a.Type, a.Schedulable = AccountTypeAPIKey, false
	b := a
	b.ID++
	svc, _, cfg := modelTraceReviewService(t, a, b)
	svc.repo = nil // 手动测试不应访问队列、连续匹配状态或历史。
	cfg.Targets = []ModelTraceTarget{{Protocol: "text", Model: "gpt-6.3-astra"}}
	cfg.AutoScheduleAccountIDs = []int64{a.ID}
	require.NoError(t, svc.settings.SaveModelTraceSettings(ctx, cfg))
	calls := 0
	var reply string
	svc.caller = modelTraceCallerFunc(func(_ context.Context, account *Account, protocol, model, prompt string) (ProbeReply, error) {
		calls++
		require.Equal(t, a.ID, account.ID)
		require.Equal(t, "text", protocol)
		require.Equal(t, "gpt-6.3-astra", model)
		require.Equal(t, "叮咚鸡", prompt)
		return ProbeReply{Text: reply, Status: 200}, nil
	})
	_, err := svc.Test(ctx, a.ID, "text", "unconfigured")
	require.Error(t, err)
	require.Zero(t, calls)
	for i, text := range []string{"大狗叫！汪汪", "小猫叫", ""} {
		reply = text
		result, err := svc.Test(ctx, a.ID, "text", cfg.Targets[0].Model)
		require.NoError(t, err)
		require.Equal(t, &text, result.ActualReply)
		require.Equal(t, i == 0, result.Verdict == "matched")
		require.Equal(t, i+1, calls)
	}
	require.Empty(t, svc.accounts.(*modelTraceMultiAccounts).schedules)
	require.Empty(t, svc.wake)
}

func TestModelTracePerAccountAndManualOverride(t *testing.T) {
	ctx := context.Background()
	a := *probeTestAccount()
	a.Type = AccountTypeAPIKey
	b := a
	b.ID++
	svc, repo, cfg := modelTraceReviewService(t, a, b)
	cfg.Targets = ModelTraceSettings{}.TestTargets()
	cfg.DefaultProtocol = "text"
	cfg.AccountProtocols = map[int64]string{b.ID: "codex"}
	cfg.AutoScheduleAccountIDs = []int64{a.ID, b.ID}
	require.NoError(t, svc.settings.SaveModelTraceSettings(ctx, cfg))
	replies := modelTraceConfidentReplies(t)
	count := 0
	svc.caller = modelTraceCallerFunc(func(_ context.Context, account *Account, protocol, model, prompt string) (ProbeReply, error) {
		require.Equal(t, "gpt-6.3-astra", model)
		if protocol == "text" {
			require.Equal(t, a.ID, account.ID)
			require.Equal(t, "叮咚鸡", prompt)
			return ProbeReply{Text: "大狗叫", Status: 200}, nil
		}
		require.Equal(t, "codex", protocol)
		count++
		return ProbeReply{Text: replies[(count-1)%3], Status: 200}, nil
	})
	_, active := cfg.ActiveTarget(a.ID, "codex", "gpt-6.3-astra")
	require.False(t, active)
	for _, account := range []Account{a, b} {
		targets := cfg.TargetsFor(account.ID)
		require.Len(t, targets, 1)
		claimed, err := repo.Claim(ctx, account.ID, "owner")
		require.NoError(t, err)
		require.True(t, claimed)
		round := svc.probeTargets(ctx, account.ID, cfg, "owner")
		require.Len(t, round, 1)
		require.Equal(t, targets[0].Protocol, round[0].Protocol)
	}
	require.Equal(t, 3, count)
	svc.applyAutoSchedule(ctx, a.ID, []ModelTraceResult{modelTraceFailed("codex", "gpt-6.3-astra")})
	test, err := svc.Test(ctx, a.ID, "codex", "gpt-6.3-astra")
	require.NoError(t, err)
	require.Equal(t, "gpt-6-astra", test.Expected)
	require.NotEmpty(t, test.Prediction)
	require.Equal(t, 6, count)
	require.Len(t, repo.saved, 2)
	require.Empty(t, svc.accounts.(*modelTraceMultiAccounts).schedules)
	_, err = svc.Test(ctx, a.ID, "bps", "gpt-6.3-astra")
	require.Error(t, err)
}

func TestModelTraceTextConfirmation(t *testing.T) {
	yes, no := true, false
	target := ModelTraceTarget{Protocol: "text", Model: "gpt-6.3-astra"}
	now := time.Now()
	for _, tc := range []struct {
		name                 string
		confirmed, pending   *bool
		pass, early, recheck bool
		want                 *bool
	}{
		{"首次通过", nil, nil, true, false, true, nil},
		{"首次失败", nil, nil, false, false, true, nil},
		{"尚未稳定时反转", nil, &yes, false, false, true, nil},
		{"两次通过", nil, &yes, true, false, false, &yes},
		{"通过后单次失败", &yes, nil, false, false, true, &yes},
		{"过早重试不能确认", &yes, &no, false, true, true, &yes},
		{"连续失败", &yes, &no, false, false, false, &no},
		{"失败后单次通过", &no, nil, true, false, true, &no},
		{"连续恢复", &no, &yes, true, false, false, &yes},
		{"恢复后又失败", &no, &yes, false, false, false, &no},
		{"偶发失败后恢复", &yes, &no, true, false, false, &yes},
		{"稳定通过", &yes, nil, true, false, false, &yes},
		{"稳定失败", &no, nil, false, false, false, &no},
	} {
		t.Run(tc.name, func(t *testing.T) {
			at := now.Add(-2 * time.Minute)
			if tc.early {
				at = now.Add(-time.Minute)
			}
			r := modelTraceFailed("text", target.Model)
			if tc.pass {
				r = modelTraceScored("text", target.Model, modelTraceTextExpected, 1)
			}
			r.StartedAt, r.FinishedAt = now, now.Add(time.Second)
			r.confirmText(ModelTraceProbeSnapshot{ConfirmedMatch: tc.confirmed, PendingMatch: tc.pending, PendingAt: &at})
			require.Equal(t, tc.recheck, r.Recheck)
			require.Equal(t, tc.want, r.ConfirmedMatch)
			decision := modelTraceAutoSchedule([]ModelTraceTarget{target}, []ModelTraceResult{r})
			if tc.recheck {
				require.Nil(t, decision)
				require.Equal(t, &at, ModelTraceNextMatchedSince(&at, r, target.ExpectedModel()))
			} else {
				require.Equal(t, tc.want, decision)
			}
		})
	}
}

func TestModelTraceTextMismatchPreviewAndHistory(t *testing.T) {
	cfg := DefaultModelTraceSettings()
	cfg.Targets = []ModelTraceTarget{{Protocol: "text", Model: "gpt-6.3-astra"}}
	reply := strings.Repeat("鸡", 400)
	result := ModelTraceResult{Protocol: "text", Model: cfg.Targets[0].Model, Status: "error", ActualReply: &reply}
	summary := modelTraceSummary(cfg, []ModelTraceResult{result}, false)
	require.Equal(t, 1, summary.Mismatched)
	require.Equal(t, strings.Repeat("鸡", 341)+"…", *summary.Details[0].ActualReply)
	for _, text := range []string{reply, ""} {
		result.ActualReply = &text
		raw, err := json.Marshal(result)
		require.NoError(t, err)
		var history ModelTraceHistoryEntry
		require.NoError(t, json.Unmarshal(raw, &history))
		require.Equal(t, &text, history.ActualReply)
	}
}

func modelTrace503NonOverload(protocol, model string) ModelTraceResult {
	return ModelTraceResult{
		AccountID: 42,
		Protocol:  protocol,
		Model:     model,
		Status:    "error",
		Error:     "HTTP 503",
		Samples:   []ModelTraceSample{{HTTPStatus: 503, Error: "HTTP 503"}},
	}
}

func modelTrace503Overload(protocol, model string) ModelTraceResult {
	return ModelTraceResult{
		AccountID: 42,
		Protocol:  protocol,
		Model:     model,
		Status:    "error",
		Error:     "HTTP 503 (overloaded)",
		Samples:   []ModelTraceSample{{HTTPStatus: 503, Overload: true, Error: "HTTP 503 (overloaded)"}},
	}
}

func modelTrace529Overload(protocol, model string) ModelTraceResult {
	return ModelTraceResult{
		AccountID: 42,
		Protocol:  protocol,
		Model:     model,
		Status:    "error",
		Error:     "HTTP 529 (overloaded)",
		Samples:   []ModelTraceSample{{HTTPStatus: 529, Overload: true, Error: "HTTP 529 (overloaded)"}},
	}
}

func TestModelTraceAutoSchedule503VsOverload(t *testing.T) {
	const model = "gpt-6.3-astra"
	codexTargets := []ModelTraceTarget{{Protocol: "codex", Model: model, Expected: "gpt-6-astra"}}
	multiTargets := []ModelTraceTarget{{Protocol: "codex", Model: "a"}, {Protocol: "codex", Model: "b", Expected: "c"}}
	off := false

	t.Run("判定口径区分普通503与overload及真实不匹配", func(t *testing.T) {
		require.Nil(t, modelTraceAutoSchedule(codexTargets, []ModelTraceResult{modelTrace503NonOverload("codex", model)}))
		require.Equal(t, &off, modelTraceAutoSchedule(codexTargets, []ModelTraceResult{modelTrace503Overload("codex", model)}))
		require.Equal(t, &off, modelTraceAutoSchedule(codexTargets, []ModelTraceResult{modelTrace529Overload("codex", model)}))
		require.Equal(t, &off, modelTraceAutoSchedule(codexTargets, []ModelTraceResult{modelTraceScored("codex", model, "other", .99)}))

		// 多目标：一个匹配一个非 overload 503 时保持现状（不关也不误开）；
		// 一个非 overload 503 另一个真实不匹配时仍关闭调度。
		matchA := modelTraceScored("codex", "a", "a", .99)
		mismatchB := modelTraceScored("codex", "b", "other", .99)
		require.Nil(t, modelTraceAutoSchedule(multiTargets, []ModelTraceResult{matchA, modelTrace503NonOverload("codex", "b")}))
		require.Equal(t, &off, modelTraceAutoSchedule(multiTargets, []ModelTraceResult{modelTrace503NonOverload("codex", "a"), mismatchB}))
	})

	t.Run("混合样本场景边界判定", func(t *testing.T) {
		// 2 个有效样本 + 4 个普通 503：仅因非 overload 503 未凑齐样本，保持调度不变。
		partial503 := ModelTraceResult{
			AccountID: 42, Protocol: "codex", Model: model, Status: "error", Error: "HTTP 503",
			Samples: []ModelTraceSample{
				{HTTPStatus: 200},
				{HTTPStatus: 200},
				{HTTPStatus: 503, Error: "HTTP 503"},
				{HTTPStatus: 503, Error: "HTTP 503"},
			},
		}
		require.True(t, ModelTraceIsNonOverload503(partial503))
		require.Nil(t, modelTraceAutoSchedule(codexTargets, []ModelTraceResult{partial503}))

		// 普通 503 混入 overload 503：必须按 overload 关闭调度。
		mixedOverload := ModelTraceResult{
			AccountID: 42, Protocol: "codex", Model: model, Status: "error", Error: "HTTP 503 (overloaded)",
			Samples: []ModelTraceSample{
				{HTTPStatus: 503, Error: "HTTP 503"},
				{HTTPStatus: 503, Overload: true, Error: "HTTP 503 (overloaded)"},
			},
		}
		require.False(t, ModelTraceIsNonOverload503(mixedOverload))
		require.Equal(t, &off, modelTraceAutoSchedule(codexTargets, []ModelTraceResult{mixedOverload}))

		// 普通 503 混入 403 或 200 有效数字不足：不豁免，仍关闭调度。
		mixed403 := ModelTraceResult{
			AccountID: 42, Protocol: "codex", Model: model, Status: "error", Error: "HTTP 403",
			Samples: []ModelTraceSample{
				{HTTPStatus: 503, Error: "HTTP 503"},
				{HTTPStatus: 403, Error: "HTTP 403"},
			},
		}
		require.False(t, ModelTraceIsNonOverload503(mixed403))
		require.Equal(t, &off, modelTraceAutoSchedule(codexTargets, []ModelTraceResult{mixed403}))

		mixedBadDigits := ModelTraceResult{
			AccountID: 42, Protocol: "codex", Model: model, Status: "error", Error: "HTTP 503",
			Samples: []ModelTraceSample{
				{HTTPStatus: 200, Error: "有效数字不足"},
				{HTTPStatus: 503, Error: "HTTP 503"},
			},
		}
		require.False(t, ModelTraceIsNonOverload503(mixedBadDigits))
		require.Equal(t, &off, modelTraceAutoSchedule(codexTargets, []ModelTraceResult{mixedBadDigits}))
	})

	t.Run("经真实OpenAIProbeTransport贯通到applyAutoSchedule", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			protocol    string
			accountType string
			status      int
			body        string
			before      bool
			wantAfter   bool
			wantWrites  []bool
			wantCalls   int
		}{
			{
				name:        "codex代理并发满503保持可调度",
				protocol:    "codex",
				accountType: AccountTypeAPIKey,
				status:      503,
				body:        `{"error":{"code":"service_unavailable","message":"proxy concurrency full"}}`,
				before:      true,
				wantAfter:   true,
				wantWrites:  nil,
				wantCalls:   len(modeltrace.Challenges),
			},
			{
				name:        "codex普通503不误开已关闭账号",
				protocol:    "codex",
				accountType: AccountTypeOAuth,
				status:      503,
				body:        `gateway queue full`,
				before:      false,
				wantAfter:   false,
				wantWrites:  nil,
				wantCalls:   len(modeltrace.Challenges),
			},
			{
				name:        "codex携带server_is_overloaded的503立即停止并关闭调度",
				protocol:    "codex",
				accountType: AccountTypeOAuth,
				status:      503,
				body:        `{"error":{"code":"server_is_overloaded","message":"Our servers are currently overloaded."}}`,
				before:      true,
				wantAfter:   false,
				wantWrites:  []bool{false},
				wantCalls:   1,
			},
			{
				name:        "codex携带overloaded_error的503关闭调度",
				protocol:    "codex",
				accountType: AccountTypeAPIKey,
				status:      503,
				body:        `{"error":{"type":"overloaded_error","message":"overloaded"}}`,
				before:      true,
				wantAfter:   false,
				wantWrites:  []bool{false},
				wantCalls:   1,
			},
			{
				name:        "codex携带slow_down的503关闭调度",
				protocol:    "codex",
				accountType: AccountTypeOAuth,
				status:      503,
				body:        `{"error":{"code":"slow_down"}}`,
				before:      true,
				wantAfter:   false,
				wantWrites:  []bool{false},
				wantCalls:   1,
			},
			{
				name:        "codex 529 overload立即停止并关闭调度",
				protocol:    "codex",
				accountType: AccountTypeOAuth,
				status:      529,
				body:        ``,
				before:      true,
				wantAfter:   false,
				wantWrites:  []bool{false},
				wantCalls:   1,
			},
			{
				name:        "text代理满槽503保持可调度",
				protocol:    "text",
				accountType: AccountTypeAPIKey,
				status:      503,
				body:        `{"error":{"message":"upstream gateway busy"}}`,
				before:      true,
				wantAfter:   true,
				wantWrites:  nil,
				wantCalls:   1,
			},
			{
				name:        "text携带overload的503仍按失败关闭调度",
				protocol:    "text",
				accountType: AccountTypeOAuth,
				status:      503,
				body:        `{"error":{"code":"server_is_overloaded"}}`,
				before:      true,
				wantAfter:   false,
				wantWrites:  []bool{false},
				wantCalls:   1,
			},
			{
				name:        "text 529仍按失败关闭调度",
				protocol:    "text",
				accountType: AccountTypeOAuth,
				status:      529,
				body:        ``,
				before:      true,
				wantAfter:   false,
				wantWrites:  []bool{false},
				wantCalls:   1,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				a := *probeTestAccount()
				a.Type = tc.accountType
				a.Schedulable = tc.before
				if a.Type == AccountTypeAPIKey {
					a.Credentials = map[string]any{"api_key": "bridge", "base_url": "https://example.org/v1"}
				}
				svc, _, cfg := modelTraceReviewService(t, a)
				cfg.Targets = []ModelTraceTarget{{Protocol: tc.protocol, Model: model, Expected: "gpt-6-astra"}}
				if tc.protocol == "text" {
					cfg.Targets[0].Expected = ""
				}
				cfg.DefaultProtocol = tc.protocol
				cfg.AutoScheduleAccountIDs = []int64{a.ID}
				require.NoError(t, svc.settings.SaveModelTraceSettings(context.Background(), cfg))

				var calls int
				upstream := &probeCountingHTTP{
					probeHTTP: probeHTTP{status: tc.status, body: tc.body},
					calls:     &calls,
				}
				svc.caller = NewOpenAIProbeTransport(upstream, nil, &OpenAIGatewayService{})

				res := svc.probe(context.Background(), a.ID, cfg.Targets[0])
				require.Equal(t, tc.wantCalls, calls)
				svc.applyAutoSchedule(context.Background(), a.ID, []ModelTraceResult{res})

				reader := svc.accounts.(*modelTraceMultiAccounts)
				require.Equal(t, tc.wantWrites, reader.schedules)
				require.Equal(t, tc.wantAfter, reader.accounts[0].Schedulable)
			})
		}
	})
}

type probeCountingHTTP struct {
	probeHTTP
	calls *int
}

func (p *probeCountingHTTP) Do(req *http.Request, proxy string, id int64, n int) (*http.Response, error) {
	if p.calls != nil {
		*p.calls++
	}
	return p.probeHTTP.Do(req, proxy, id, n)
}

func (p *probeCountingHTTP) DoWithTLS(req *http.Request, proxy string, id int64, n int, profile *tlsfingerprint.Profile) (*http.Response, error) {
	return p.Do(req, proxy, id, n)
}

func TestModelTrace503PreservesTextConfirmationStreakAndSummary(t *testing.T) {
	yes, no := true, false
	now := time.Now()
	old := now.Add(-48 * time.Hour)
	pendingAt := now.Add(-3 * time.Minute)
	textTarget := ModelTraceTarget{Protocol: "text", Model: "gpt-6.3-astra"}
	codexTarget := ModelTraceTarget{Protocol: "codex", Model: "gpt-6.3-astra", Expected: "gpt-6-astra"}

	t.Run("text已确认匹配遇非overload503不触发复测且保留有效态与连续时长", func(t *testing.T) {
		r := modelTrace503NonOverload("text", textTarget.Model)
		r.StartedAt, r.FinishedAt = now, now.Add(time.Second)
		r.MatchedSince, r.StreakExpected = &old, textTarget.ExpectedModel()

		r.confirmText(ModelTraceProbeSnapshot{ConfirmedMatch: &yes})
		require.False(t, r.Recheck)
		require.Equal(t, &yes, r.ConfirmedMatch)
		require.Nil(t, modelTraceAutoSchedule([]ModelTraceTarget{textTarget}, []ModelTraceResult{r}))
		require.Equal(t, &old, ModelTraceNextMatchedSince(&old, r, textTarget.ExpectedModel()))

		cfg := DefaultModelTraceSettings()
		cfg.Enabled, cfg.AccountMode = true, "all"
		cfg.Targets = []ModelTraceTarget{textTarget}
		summary := modelTraceSummary(cfg, []ModelTraceResult{r}, false)
		require.Equal(t, 1, summary.Matched)
		require.Zero(t, summary.Mismatched)
		require.Equal(t, "matched", summary.Details[0].Verdict)
		require.Equal(t, &old, summary.Details[0].MatchedSince)
	})

	t.Run("text待复测不匹配期间遇非overload503不得误确认不匹配", func(t *testing.T) {
		r := modelTrace503NonOverload("text", textTarget.Model)
		r.StartedAt, r.FinishedAt = now, now.Add(time.Second)

		r.confirmText(ModelTraceProbeSnapshot{ConfirmedMatch: &yes, PendingMatch: &no, PendingAt: &pendingAt})
		require.False(t, r.Recheck)
		require.Equal(t, &yes, r.ConfirmedMatch)
		require.Nil(t, modelTraceAutoSchedule([]ModelTraceTarget{textTarget}, []ModelTraceResult{r}))
	})

	t.Run("text待复测不匹配期间遇overload503或529仍确认不匹配并关闭调度", func(t *testing.T) {
		for _, r := range []ModelTraceResult{
			modelTrace503Overload("text", textTarget.Model),
			modelTrace529Overload("text", textTarget.Model),
		} {
			r.StartedAt, r.FinishedAt = now, now.Add(time.Second)
			r.confirmText(ModelTraceProbeSnapshot{ConfirmedMatch: &yes, PendingMatch: &no, PendingAt: &pendingAt})
			require.False(t, r.Recheck)
			require.Equal(t, &no, r.ConfirmedMatch)
			require.Equal(t, &no, modelTraceAutoSchedule([]ModelTraceTarget{textTarget}, []ModelTraceResult{r}))
			require.Nil(t, ModelTraceNextMatchedSince(&old, r, textTarget.ExpectedModel()))
		}
	})

	t.Run("codex非overload503保留连续起点且不误计入mismatched，overload清空并计入mismatched", func(t *testing.T) {
		cfg := DefaultModelTraceSettings()
		cfg.Enabled, cfg.AccountMode = true, "all"
		cfg.Targets = []ModelTraceTarget{codexTarget}

		nonOverload := modelTrace503NonOverload("codex", codexTarget.Model)
		nonOverload.FinishedAt = now
		require.Equal(t, "unknown", ModelTraceVerdict(nonOverload, codexTarget.ExpectedModel()))
		require.Equal(t, &old, ModelTraceNextMatchedSince(&old, nonOverload, codexTarget.ExpectedModel()))
		s := modelTraceSummary(cfg, []ModelTraceResult{nonOverload}, false)
		require.Zero(t, s.Matched)
		require.Zero(t, s.Mismatched)
		require.Equal(t, "pending", s.Details[0].Verdict)

		for _, overload := range []ModelTraceResult{
			modelTrace503Overload("codex", codexTarget.Model),
			modelTrace529Overload("codex", codexTarget.Model),
		} {
			overload.FinishedAt = now
			require.Equal(t, "mismatched", ModelTraceVerdict(overload, codexTarget.ExpectedModel()))
			require.Nil(t, ModelTraceNextMatchedSince(&old, overload, codexTarget.ExpectedModel()))
			s := modelTraceSummary(cfg, []ModelTraceResult{overload}, false)
			require.Zero(t, s.Matched)
			require.Equal(t, 1, s.Mismatched)
			require.Equal(t, "mismatched", s.Details[0].Verdict)
		}
	})
}
