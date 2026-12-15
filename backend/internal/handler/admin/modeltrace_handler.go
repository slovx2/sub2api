package admin

import (
	"strconv"

	"github.com/Wei-Shaw/sub2api/internal/pkg/modeltrace"
	"github.com/Wei-Shaw/sub2api/internal/pkg/response"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
)

func (h *AccountHandler) SetModelTraceService(s *service.ModelTraceService) { h.modeltrace = s }
func (h *AccountHandler) GetModelTraceSettings(c *gin.Context) {
	cfg, err := h.modeltrace.Settings(c.Request.Context())
	if err != nil {
		response.InternalError(c, "读取探测配置失败")
		return
	}
	accounts, err := h.modeltrace.Accounts(c.Request.Context())
	if err != nil {
		response.InternalError(c, "读取账号列表失败")
		return
	}
	// 读取配置时过滤已删除或不可探测的历史残留账号 ID，保证界面状态与生效账号一致。
	if cfg.AccountMode == "selected" && len(cfg.AccountIDs) > 0 {
		eligible := make(map[int64]bool, len(accounts))
		for _, a := range accounts {
			eligible[a.ID] = true
		}
		filtered := make([]int64, 0, len(cfg.AccountIDs))
		for _, id := range cfg.AccountIDs {
			if eligible[id] {
				filtered = append(filtered, id)
			}
		}
		cfg.AccountIDs = filtered
	}
	cfg.Targets = cfg.TestTargets()
	if cfg.DefaultProtocol == "" {
		cfg.DefaultProtocol = cfg.Targets[0].Protocol
	}
	response.Success(c, gin.H{"config": cfg, "accounts": accounts, "candidates": modeltrace.Models(), "bank_version": modeltrace.Version()})
}
func (h *AccountHandler) SaveModelTraceSettings(c *gin.Context) {
	var cfg service.ModelTraceSettings
	if err := c.ShouldBindJSON(&cfg); err != nil {
		response.BadRequest(c, "配置格式无效")
		return
	}
	if err := cfg.Validate(); err != nil {
		response.BadRequest(c, err.Error())
		return
	}
	saved, err := h.modeltrace.SaveSettings(c.Request.Context(), cfg)
	if err != nil {
		response.BadRequest(c, err.Error())
		return
	}
	response.Success(c, saved)
}
func (h *AccountHandler) RunModelTrace(c *gin.Context) {
	result, err := h.modeltrace.RunNow(c.Request.Context())
	if err != nil {
		response.BadRequest(c, err.Error())
		return
	}
	response.Success(c, result)
}

func (h *AccountHandler) TestModelTrace(c *gin.Context) {
	var req struct {
		AccountID int64  `json:"account_id" binding:"gt=0"`
		Protocol  string `json:"protocol" binding:"required,oneof=text codex"`
		Model     string `json:"model" binding:"required,max=256"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "账号 ID 或探测模型无效")
		return
	}
	result, err := h.modeltrace.Test(c.Request.Context(), req.AccountID, req.Protocol, req.Model)
	if err != nil {
		response.BadRequest(c, err.Error())
		return
	}
	c.Header("Cache-Control", "no-store")
	response.Success(c, result)
}

func (h *AccountHandler) GetModelTraceHistory(c *gin.Context) {
	id, err := strconv.ParseInt(c.Query("account_id"), 10, 64)
	if err != nil || id <= 0 {
		response.BadRequest(c, "账号 ID 无效")
		return
	}
	page, err := h.modeltrace.History(c.Request.Context(), id, c.Query("protocol"), c.Query("model"), c.Query("cursor"))
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	response.Success(c, page)
}
