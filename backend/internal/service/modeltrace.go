package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/modeltrace"
)

func isValidModelTraceProtocol(protocol string) bool {
	return protocol == "codex" || protocol == "text"
}

const modelTraceTextPrompt = "叮咚鸡"
const modelTraceTextExpected = "大狗叫"

const modelTraceSettingKey = "modeltrace"

type ModelTraceTarget struct {
	Protocol string `json:"protocol"`
	Model    string `json:"model"`
	Expected string `json:"expected_model"`
}

func (t ModelTraceTarget) ExpectedModel() string {
	if t.Protocol == "text" {
		return modelTraceTextExpected
	}
	if t.Expected != "" {
		return t.Expected
	}
	return t.Model
}
func (t ModelTraceTarget) key() string { return t.Protocol + "\x00" + t.Model }

type ModelTraceSettings struct {
	Enabled                bool               `json:"enabled"`
	AccountMode            string             `json:"account_mode"`
	AccountIDs             []int64            `json:"account_ids"`
	DefaultProtocol        string             `json:"default_protocol"`
	AccountProtocols       map[int64]string   `json:"account_protocols"`
	AutoScheduleAccountIDs []int64            `json:"auto_schedule_account_ids"`
	Targets                []ModelTraceTarget `json:"targets"`
	IntervalMinutes        int                `json:"interval_minutes"`
	Concurrency            int                `json:"concurrency"`
}

func DefaultModelTraceSettings() ModelTraceSettings {
	return ModelTraceSettings{AccountMode: "selected", AccountIDs: []int64{}, AccountProtocols: map[int64]string{}, AutoScheduleAccountIDs: []int64{}, Targets: []ModelTraceTarget{}, IntervalMinutes: 30, Concurrency: 5}
}
func (s *ModelTraceSettings) Validate() error {
	if s.AccountIDs == nil {
		s.AccountIDs = []int64{}
	}
	if s.AutoScheduleAccountIDs == nil {
		s.AutoScheduleAccountIDs = []int64{}
	}
	if s.Targets == nil {
		s.Targets = []ModelTraceTarget{}
	}
	if s.AccountMode == "all" {
		s.AccountIDs = []int64{}
	}

	if s.AccountMode != "all" && s.AccountMode != "selected" {
		return fmt.Errorf("账号模式无效")
	}
	if s.IntervalMinutes < 10 || s.IntervalMinutes > 525600 {
		return fmt.Errorf("间隔必须为 10–525600 分钟")
	}
	if s.Concurrency < 1 || s.Concurrency > 50 {
		return fmt.Errorf("并发数必须为 1–50")
	}
	if s.Enabled && (len(s.Targets) == 0 || s.AccountMode == "selected" && len(s.AccountIDs) == 0) {
		return fmt.Errorf("启用探测需要选择账号和至少一个模型")
	}
	seen := map[string]bool{}
	for i := range s.Targets {
		t := &s.Targets[i]
		t.Model = strings.TrimSpace(t.Model)
		t.Expected = strings.TrimSpace(t.Expected)
		if t.Protocol == "text" {
			t.Expected = ""
		}
		if !isValidModelTraceProtocol(t.Protocol) {
			return fmt.Errorf("探测方式只能为 ModelTrace 或文字探测")
		}
		if t.Model == "" || len(t.Model) > 256 || len(t.Expected) > 256 {
			return fmt.Errorf("模型名不能为空且不能超过 256 字节")
		}
		if seen[t.key()] {
			return fmt.Errorf("协议和模型组合不能重复")
		}
		seen[t.key()] = true
	}
	if s.DefaultProtocol == "" && len(s.Targets) > 0 {
		s.DefaultProtocol = s.Targets[0].Protocol
	}
	if s.AccountProtocols == nil {
		s.AccountProtocols = map[int64]string{}
	}
	valid := func(protocol string) bool {
		return isValidModelTraceProtocol(protocol) && slices.ContainsFunc(s.Targets, func(t ModelTraceTarget) bool { return t.Protocol == protocol })
	}
	if (s.DefaultProtocol != "" || s.Enabled) && !valid(s.DefaultProtocol) {
		return fmt.Errorf("请为默认探测方式配置模型")
	}
	for id, protocol := range s.AccountProtocols {
		if id <= 0 || !valid(protocol) {
			return fmt.Errorf("账号 %d 的探测方式或模型无效", id)
		}
	}
	// 自动调度列表不要求账号仍可探测：已删除账号的残留 ID 在界面不可见，运行时读取账号后再判断。
	for _, list := range [][]int64{s.AccountIDs, s.AutoScheduleAccountIDs} {
		ids := map[int64]bool{}
		for _, id := range list {
			if id <= 0 || ids[id] {
				return fmt.Errorf("账号 ID 无效或重复")
			}
			ids[id] = true
		}
	}
	return nil
}
func ModelTraceEligible(a *Account) bool {
	return a != nil && (a.IsOpenAIOAuth() || a.IsOpenAIApiKey()) && !a.IsShadow() && !a.IsOpenAIAgentIdentity() && !a.IsOpenAIPersonalAccessToken()
}

// 补齐手动测试和设置页的备选方式，不改变已保存的定时任务。
func (s ModelTraceSettings) TestTargets() []ModelTraceTarget {
	targets := slices.Clone(s.Targets)
	for _, preset := range []ModelTraceTarget{{Protocol: "text", Model: "gpt-6.3-astra"}, {Protocol: "codex", Model: "gpt-6.3-astra", Expected: "gpt-6-astra"}} {
		if !slices.ContainsFunc(targets, func(t ModelTraceTarget) bool { return t.Protocol == preset.Protocol }) {
			targets = append(targets, preset)
		}
	}
	return targets
}

func (s ModelTraceSettings) TargetsFor(id int64) []ModelTraceTarget {
	protocol := s.AccountProtocols[id]
	if protocol == "" {
		protocol = s.DefaultProtocol
	}
	if protocol == "" && len(s.Targets) > 0 {
		protocol = s.Targets[0].Protocol
	}
	var targets []ModelTraceTarget
	for _, target := range s.Targets {
		if target.Protocol == protocol {
			targets = append(targets, target)
		}
	}
	return targets
}
func (s ModelTraceSettings) Includes(a *Account) bool {
	return ModelTraceEligible(a) && s.includesID(a.ID)
}
func (s ModelTraceSettings) includesID(accountID int64) bool {
	if s.AccountMode == "all" {
		return true
	}
	for _, id := range s.AccountIDs {
		if id == accountID {
			return true
		}
	}
	return false
}

// autoSchedulesID 判断账号的调度开关是否由探测结果接管：功能启用、纳入探测、勾选开关三者同时成立。
// 勾选列表与纳入范围独立保存，未纳入探测的账号也可以预先勾选。
func (s ModelTraceSettings) autoSchedulesID(accountID int64) bool {
	return s.Enabled && s.includesID(accountID) && slices.Contains(s.AutoScheduleAccountIDs, accountID)
}
func (s *SettingService) GetModelTraceSettings(ctx context.Context) (ModelTraceSettings, error) {
	cfg := DefaultModelTraceSettings()
	raw, err := s.settingRepo.GetValue(ctx, modelTraceSettingKey)
	if errors.Is(err, ErrSettingNotFound) || err == nil && strings.TrimSpace(raw) == "" {
		return cfg, nil
	}
	if err != nil {
		return cfg, err
	}
	if err = json.Unmarshal([]byte(raw), &cfg); err != nil {
		return cfg, err
	}
	return cfg, cfg.Validate()
}
func (s *SettingService) SaveModelTraceSettings(ctx context.Context, cfg ModelTraceSettings) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return s.settingRepo.Set(ctx, modelTraceSettingKey, string(raw))
}

type ModelTraceSample struct {
	modeltrace.Diagnostic
	HTTPStatus int    `json:"http_status"`
	Overload   bool   `json:"overload,omitempty"`
	Error      string `json:"error,omitempty"`
}
type ModelTraceResult struct {
	MatchedSince   *time.Time             `json:"-"`
	StreakExpected string                 `json:"-"`
	AccountID      int64                  `json:"account_id"`
	Protocol       string                 `json:"protocol"`
	Model          string                 `json:"model"`
	UpstreamModel  string                 `json:"upstream_model,omitempty"`
	Status         string                 `json:"status"`
	Prediction     string                 `json:"prediction,omitempty"`
	Probability    float64                `json:"probability"`
	Candidates     []modeltrace.Candidate `json:"candidates,omitempty"`
	Samples        []ModelTraceSample     `json:"samples,omitempty"`
	Error          string                 `json:"error,omitempty"`
	// 手动测试返回完整回复，定时探测只存错答；空串表示空回复，nil 表示无可展示的回复。
	ActualReply    *string   `json:"actual_reply,omitempty"`
	ConfirmedMatch *bool     `json:"confirmed_match,omitempty"`
	Recheck        bool      `json:"recheck,omitempty"`
	BankVersion    string    `json:"bank_version"`
	StartedAt      time.Time `json:"started_at"`
	FinishedAt     time.Time `json:"finished_at"`
}
type ModelTraceDetail struct {
	ModelTraceResult
	Expected     string     `json:"expected_model"`
	Verdict      string     `json:"verdict"`
	MatchedSince *time.Time `json:"matched_since"`
}
type ModelTraceSummary struct {
	Enabled      bool               `json:"enabled"`
	Running      bool               `json:"running"`
	AutoSchedule bool               `json:"auto_schedule"`
	Matched      int                `json:"matched"`
	Mismatched   int                `json:"mismatched"`
	Details      []ModelTraceDetail `json:"details"`
	TestTargets  []ModelTraceTarget `json:"test_targets"`
}

func modelTraceSummary(cfg ModelTraceSettings, results []ModelTraceResult, running bool) *ModelTraceSummary {
	summary := &ModelTraceSummary{Enabled: cfg.Enabled, Running: running, Details: []ModelTraceDetail{}}
	byKey := map[string]ModelTraceResult{}
	for _, r := range results {
		byKey[r.Protocol+"\x00"+r.Model] = r
	}
	for _, t := range cfg.Targets {
		r, ok := byKey[t.key()]
		if !ok {
			r = ModelTraceResult{Protocol: t.Protocol, Model: t.Model, Status: "pending"}
		}
		// 列表只返回长回复的预览，探测历史保留完整内容。
		const previewBytes = 1024
		if r.ActualReply != nil && len(*r.ActualReply) > previewBytes {
			preview := truncateUTF8(*r.ActualReply, previewBytes) + "…"
			r.ActualReply = &preview
		}
		d := ModelTraceDetail{ModelTraceResult: r, Expected: t.ExpectedModel(), Verdict: "unknown"}
		d.Verdict = ModelTraceVerdict(r, d.Expected)
		if r.Recheck || ModelTraceIsNonOverload503(r) {
			d.Verdict = "pending"
			if r.ConfirmedMatch != nil {
				if *r.ConfirmedMatch {
					d.Verdict = "matched"
				} else {
					d.Verdict = "mismatched"
				}
			}
		}
		if d.Verdict == "matched" {
			summary.Matched++
			if cfg.Enabled && cfg.includesID(r.AccountID) && r.StreakExpected == d.Expected {
				d.MatchedSince = r.MatchedSince
			}
		} else if d.Status != "pending" && d.Verdict != "pending" {
			// 无法判定（请求失败/样本不足）与低置信度无法确定均等同于不匹配计入摘要。
			summary.Mismatched++
		}
		summary.Details = append(summary.Details, d)
	}
	return summary
}

type ModelTraceState struct {
	Running   bool
	Requested bool
	NextRunAt time.Time
}
type ModelTraceQueueResult struct {
	Accepted    int `json:"accepted"`
	Running     int `json:"running"`
	Unavailable int `json:"unavailable"`
}
type ModelTraceLease interface {
	Check(context.Context) error
	Close()
}
type ModelTraceRepository interface {
	UpdateSettings(context.Context, ModelTraceSettings, []int64) error
	BeginProbe(context.Context, int64, ModelTraceTarget) (*ModelTraceProbeSnapshot, error)
	History(context.Context, ModelTraceHistoryQuery) (ModelTraceHistoryPage, error)
	PruneHistory(context.Context) error
	Acquire(context.Context) (ModelTraceLease, error)
	Recover(context.Context, time.Duration) error
	ClearQueue(context.Context) error
	States(context.Context, []int64) (map[int64]ModelTraceState, error)
	Enqueue(context.Context, []int64) (ModelTraceQueueResult, error)
	Reschedule(context.Context, []int64) error
	Claim(context.Context, int64, string) (bool, error)
	Save(context.Context, ModelTraceResult, string, ModelTraceProbeSnapshot) error
	Finish(context.Context, int64, string, time.Duration) error
	Latest(context.Context, []int64) (map[int64][]ModelTraceResult, error)
}

// modelTraceAccounts 是探测对账号的全部访问面：读取，以及自动调度写入的调度开关。
type modelTraceAccounts interface {
	GetByID(context.Context, int64) (*Account, error)
	ListAllWithFilters(context.Context, string, string, string, string, int64, string) ([]Account, error)
	SetSchedulable(context.Context, int64, bool) error
}
