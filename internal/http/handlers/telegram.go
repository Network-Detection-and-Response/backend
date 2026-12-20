package handlers

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/http/middleware"
	"github.com/Network-Detection-and-Response/backend/internal/http/response"
	legalsvc "github.com/Network-Detection-and-Response/backend/internal/service/legal"
	telegramsvc "github.com/Network-Detection-and-Response/backend/internal/service/telegram"
	"github.com/gin-gonic/gin"
)

// Telegram handles account↔Telegram linking endpoints.
type Telegram struct {
	Service *telegramsvc.Service
	Legal   *legalsvc.Service
}

type linkTokenRequest struct {
	AcceptedPersonalDataConsent bool   `json:"accepted_personal_data_consent"`
	PersonalDataConsentVersion  string `json:"personal_data_consent_version"`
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

type notificationSettingsDTO struct {
	TelegramLinked  bool         `json:"telegram_linked"`
	TelegramEnabled bool         `json:"telegram_enabled"`
	MinSeverity     string       `json:"min_severity"`
	Effective       effectiveDTO `json:"effective"`
}

type effectiveDTO struct {
	CanReceive bool    `json:"can_receive"`
	Reason     *string `json:"reason"`
}

type updateNotificationSettingsRequest struct {
	TelegramEnabled *bool  `json:"telegram_enabled"`
	MinSeverity     string `json:"min_severity"`
}

// CreateLinkToken handles POST /api/v1/telegram/link-token.
func (h *Telegram) CreateLinkToken(c *gin.Context) {
	userID, ok := middleware.UserIDFromContext(c)
	if !ok {
		response.WriteUnauthorized(c, "Требуется авторизация")
		return
	}

	if h.Legal == nil {
		response.WriteError(c, http.StatusInternalServerError, response.CodeInternal,
			"Не удалось проверить согласие на обработку персональных данных")
		return
	}
	var req linkTokenRequest
	_ = c.ShouldBindJSON(&req)
	if err := h.Legal.ValidateAndRecordConsent(
		c.Request.Context(),
		userID,
		req.AcceptedPersonalDataConsent,
		req.PersonalDataConsentVersion,
	); err != nil {
		switch {
		case errors.Is(err, legalsvc.ErrAcceptanceRequired):
			response.WriteError(c, http.StatusForbidden, response.CodeValidation,
				"Для подключения Telegram необходимо отдельное согласие на обработку персональных данных")
		case errors.Is(err, legalsvc.ErrOutdatedVersion):
			response.WriteError(c, http.StatusBadRequest, response.CodeValidation,
				"Указана устаревшая редакция согласия на обработку персональных данных")
		case errors.Is(err, legalsvc.ErrUnknownVersion):
			response.WriteError(c, http.StatusBadRequest, response.CodeValidation,
				"Указана неизвестная редакция согласия на обработку персональных данных")
		default:
			response.WriteError(c, http.StatusInternalServerError, response.CodeInternal,
				"Не удалось проверить согласие на обработку персональных данных")
		}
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

// GetNotificationSettings handles GET /api/v1/telegram/notification-settings.
func (h *Telegram) GetNotificationSettings(c *gin.Context) {
	userID, ok := middleware.UserIDFromContext(c)
	if !ok {
		response.WriteUnauthorized(c, "Требуется авторизация")
		return
	}

	view, err := h.Service.GetNotificationSettings(c.Request.Context(), userID)
	if err != nil {
		response.WriteError(c, http.StatusInternalServerError, response.CodeInternal,
			"Не удалось получить настройки уведомлений")
		return
	}
	response.WriteData(c, http.StatusOK, toNotificationSettingsDTO(view))
}

// UpdateNotificationSettings handles PUT /api/v1/telegram/notification-settings.
func (h *Telegram) UpdateNotificationSettings(c *gin.Context) {
	userID, ok := middleware.UserIDFromContext(c)
	if !ok {
		response.WriteUnauthorized(c, "Требуется авторизация")
		return
	}

	var req updateNotificationSettingsRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.WriteError(c, http.StatusBadRequest, response.CodeValidation,
			"Некорректное тело запроса")
		return
	}
	if req.TelegramEnabled == nil {
		response.WriteError(c, http.StatusBadRequest, response.CodeValidation,
			"Поле telegram_enabled обязательно")
		return
	}
	if strings.TrimSpace(req.MinSeverity) == "" {
		response.WriteError(c, http.StatusBadRequest, response.CodeValidation,
			"Поле min_severity обязательно")
		return
	}

	view, err := h.Service.UpdateNotificationSettings(
		c.Request.Context(),
		userID,
		*req.TelegramEnabled,
		req.MinSeverity,
	)
	if errors.Is(err, telegramsvc.ErrInvalidMinSeverity) {
		response.WriteError(c, http.StatusBadRequest, response.CodeValidation,
			"min_severity должен быть одним из: LOW, MEDIUM, HIGH, CRITICAL")
		return
	}
	if err != nil {
		response.WriteError(c, http.StatusInternalServerError, response.CodeInternal,
			"Не удалось сохранить настройки уведомлений")
		return
	}
	response.WriteData(c, http.StatusOK, toNotificationSettingsDTO(view))
}

func toNotificationSettingsDTO(view telegramsvc.NotificationSettingsView) notificationSettingsDTO {
	dto := notificationSettingsDTO{
		TelegramLinked:  view.TelegramLinked,
		TelegramEnabled: view.TelegramEnabled,
		MinSeverity:     view.MinSeverity,
		Effective: effectiveDTO{
			CanReceive: view.CanReceive,
		},
	}
	if view.Reason != "" {
		reason := view.Reason
		dto.Effective.Reason = &reason
	}
	return dto
}
