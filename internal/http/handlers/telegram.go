package handlers

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/http/middleware"
	"github.com/Network-Detection-and-Response/backend/internal/http/response"
	telegramsvc "github.com/Network-Detection-and-Response/backend/internal/service/telegram"
	"github.com/gin-gonic/gin"
)

// Telegram handles account↔Telegram linking endpoints.
type Telegram struct {
	Service *telegramsvc.Service
}

type linkTokenDTO struct {
	Token     string `json:"token"`
	ExpiresAt string `json:"expires_at"`
	DeepLink  string `json:"deep_link"`
}

type linkStatusDTO struct {
	Linked         bool    `json:"linked"`
	TelegramUserID *string `json:"telegram_user_id,omitempty"`
	LinkedAt       *string `json:"linked_at,omitempty"`
}

// CreateLinkToken handles POST /api/v1/telegram/link-token.
func (h *Telegram) CreateLinkToken(c *gin.Context) {
	userID, ok := middleware.UserIDFromContext(c)
	if !ok {
		response.WriteUnauthorized(c, "Требуется авторизация")
		return
	}

	result, err := h.Service.CreateLinkToken(c.Request.Context(), userID)
	if errors.Is(err, telegramsvc.ErrBotUsernameNotConfigured) {
		response.WriteError(c, http.StatusServiceUnavailable, response.CodeConfiguration,
			"Telegram-бот не настроен: задайте TELEGRAM_BOT_USERNAME")
		return
	}
	if errors.Is(err, telegramsvc.ErrAlreadyLinked) {
		response.WriteError(c, http.StatusConflict, response.CodeConflict,
			"Telegram уже подключён к этому аккаунту. Сначала отключите текущую привязку.")
		return
	}
	if err != nil {
		response.WriteError(c, http.StatusInternalServerError, response.CodeInternal,
			"Не удалось создать ссылку для привязки Telegram")
		return
	}

	response.WriteData(c, http.StatusOK, linkTokenDTO{
		Token:     result.Token,
		ExpiresAt: result.ExpiresAt.UTC().Format(time.RFC3339),
		DeepLink:  result.DeepLink,
	})
}

// GetLink handles GET /api/v1/telegram/link.
func (h *Telegram) GetLink(c *gin.Context) {
	userID, ok := middleware.UserIDFromContext(c)
	if !ok {
		response.WriteUnauthorized(c, "Требуется авторизация")
		return
	}

	status, err := h.Service.GetLinkStatus(c.Request.Context(), userID)
	if err != nil {
		response.WriteError(c, http.StatusInternalServerError, response.CodeInternal,
			"Не удалось получить статус привязки Telegram")
		return
	}

	if !status.Linked {
		response.WriteData(c, http.StatusOK, linkStatusDTO{Linked: false})
		return
	}

	uid := strconv.FormatInt(*status.TelegramUserID, 10)
	at := status.LinkedAt.UTC().Format(time.RFC3339)
	response.WriteData(c, http.StatusOK, linkStatusDTO{
		Linked:         true,
		TelegramUserID: &uid,
		LinkedAt:       &at,
	})
}

// DeleteLink handles DELETE /api/v1/telegram/link.
func (h *Telegram) DeleteLink(c *gin.Context) {
	userID, ok := middleware.UserIDFromContext(c)
	if !ok {
		response.WriteUnauthorized(c, "Требуется авторизация")
		return
	}

	if err := h.Service.Unlink(c.Request.Context(), userID); err != nil {
		response.WriteError(c, http.StatusInternalServerError, response.CodeInternal,
			"Не удалось отключить Telegram")
		return
	}
	response.WriteData(c, http.StatusOK, gin.H{"ok": true})
}
