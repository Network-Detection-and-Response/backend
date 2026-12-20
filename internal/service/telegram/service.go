package telegram

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	appauth "github.com/Network-Detection-and-Response/backend/internal/auth"
	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/Network-Detection-and-Response/backend/internal/repository/postgres"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var (
	ErrBotUsernameNotConfigured = errors.New("telegram bot username not configured")
	ErrTokenInvalid             = errors.New("telegram link token invalid")
	ErrTokenExpired             = errors.New("telegram link token expired")
	ErrTokenAlreadyUsed         = errors.New("telegram link token already used")
	ErrTelegramUserTaken        = errors.New("telegram user already linked to another account")
	ErrUserAlreadyLinked        = errors.New("user already has a telegram link")
	ErrAlreadyLinked            = errors.New("telegram already linked for this user")
	ErrInvalidMinSeverity       = errors.New("invalid min_severity")
)

// LinkStore persists link tokens, Telegram bindings, and notification settings.
type LinkStore interface {
	InvalidateUnusedTelegramLinkTokens(ctx context.Context, userID uuid.UUID, usedAt time.Time) error
	CreateTelegramLinkToken(ctx context.Context, token domain.TelegramLinkToken) (domain.TelegramLinkToken, error)
	GetTelegramLinkByUserID(ctx context.Context, userID uuid.UUID) (domain.UserTelegramLink, error)
	DeleteTelegramLinkByUserID(ctx context.Context, userID uuid.UUID) (int64, error)
	GetTelegramLinkByTelegramUserID(ctx context.Context, telegramUserID int64) (domain.UserTelegramLink, error)
	DeleteTelegramLinkByTelegramUserID(ctx context.Context, telegramUserID int64) (int64, error)
	GetUserNotificationSettings(ctx context.Context, userID uuid.UUID) (domain.UserNotificationSettings, error)
	UpsertUserNotificationSettings(ctx context.Context, settings domain.UserNotificationSettings) (domain.UserNotificationSettings, error)
	CancelPendingTelegramDeliveriesForUser(ctx context.Context, userID uuid.UUID) (int64, error)
	WithinTx(ctx context.Context, fn func(tx pgx.Tx) error) error
}

// TxConsumer runs the consume path inside an open transaction (for injection in tests).
type TxConsumer func(
	ctx context.Context,
	tx pgx.Tx,
	tokenHash []byte,
	telegramUserID, telegramChatID int64,
	now time.Time,
) (domain.UserTelegramLink, error)

// ConsentWithdrawer records Telegram personal-data consent withdrawal.
type ConsentWithdrawer interface {
	WithdrawPersonalDataConsent(ctx context.Context, userID uuid.UUID) error
}

// Service issues one-time link tokens and consumes them for Telegram binding.
type Service struct {
	Store        LinkStore
	Consent      ConsentWithdrawer
	BotUsername  string
	LinkTokenTTL time.Duration
	Now          func() time.Time
	NewToken     func() (raw string, hash []byte, err error)
	ConsumeInTx  TxConsumer
}

// NewService builds a Telegram linking service.
func NewService(store LinkStore, botUsername string, linkTokenTTL time.Duration) *Service {
	if linkTokenTTL <= 0 {
		linkTokenTTL = 10 * time.Minute
	}
	return &Service{
		Store:        store,
		BotUsername:  normalizeBotUsername(botUsername),
		LinkTokenTTL: linkTokenTTL,
		Now:          func() time.Time { return time.Now().UTC() },
		NewToken:     appauth.NewSessionToken,
		ConsumeInTx:  postgres.ConsumeTelegramLinkTokenTx,
	}
}

// LinkTokenResult is returned to the authenticated client once.
type LinkTokenResult struct {
	Token     string
	ExpiresAt time.Time
	DeepLink  string
}

// LinkStatus is the binding state for the current user.
type LinkStatus struct {
	Linked         bool
	TelegramUserID *int64
	LinkedAt       *time.Time
}

// CreateLinkToken issues a one-time deep-link token for the authenticated user.
// User ID must come from the session — never from the request body.
func (s *Service) CreateLinkToken(ctx context.Context, userID uuid.UUID) (LinkTokenResult, error) {
	if s.BotUsername == "" {
		return LinkTokenResult{}, ErrBotUsernameNotConfigured
	}
	if userID == uuid.Nil {
		return LinkTokenResult{}, ErrTokenInvalid
	}

	if _, err := s.Store.GetTelegramLinkByUserID(ctx, userID); err == nil {
		return LinkTokenResult{}, ErrAlreadyLinked
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return LinkTokenResult{}, err
	}

	raw, hash, err := s.NewToken()
	if err != nil {
		return LinkTokenResult{}, err
	}

	now := s.Now()
	if err := s.Store.InvalidateUnusedTelegramLinkTokens(ctx, userID, now); err != nil {
		return LinkTokenResult{}, err
	}

	expires := now.Add(s.LinkTokenTTL)
	_, err = s.Store.CreateTelegramLinkToken(ctx, domain.TelegramLinkToken{
		ID:        uuid.New(),
		UserID:    userID,
		TokenHash: hash,
		ExpiresAt: expires,
		CreatedAt: now,
	})
	if err != nil {
		return LinkTokenResult{}, err
	}

	// Token is already base64.RawURLEncoding (URL-safe); Telegram start payload limit is 64 chars.
	deepLink := fmt.Sprintf("https://t.me/%s?start=%s", s.BotUsername, raw)
	return LinkTokenResult{
		Token:     raw,
		ExpiresAt: expires,
		DeepLink:  deepLink,
	}, nil
}

// GetLinkStatus returns whether the authenticated user has a Telegram binding.
func (s *Service) GetLinkStatus(ctx context.Context, userID uuid.UUID) (LinkStatus, error) {
	link, err := s.Store.GetTelegramLinkByUserID(ctx, userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return LinkStatus{Linked: false}, nil
	}
	if err != nil {
		return LinkStatus{}, err
	}
	uid := link.TelegramUserID
	at := link.LinkedAt
	return LinkStatus{
		Linked:         true,
		TelegramUserID: &uid,
		LinkedAt:       &at,
	}, nil
}

// Unlink removes the Telegram binding for the authenticated user only.
// Pending personal deliveries for this user are cancelled; history is retained.
func (s *Service) Unlink(ctx context.Context, userID uuid.UUID) error {
	_, err := s.Store.DeleteTelegramLinkByUserID(ctx, userID)
	if err != nil {
		return err
	}
	if _, err = s.Store.CancelPendingTelegramDeliveriesForUser(ctx, userID); err != nil {
		return err
	}
	return s.withdrawConsent(ctx, userID)
}

// GetLinkStatusByTelegramUserID is used by the bot /status command (identity from Update only).
func (s *Service) GetLinkStatusByTelegramUserID(ctx context.Context, telegramUserID int64) (LinkStatus, error) {
	if telegramUserID == 0 {
		return LinkStatus{Linked: false}, nil
	}
	link, err := s.Store.GetTelegramLinkByTelegramUserID(ctx, telegramUserID)
	if errors.Is(err, pgx.ErrNoRows) {
		return LinkStatus{Linked: false}, nil
	}
	if err != nil {
		return LinkStatus{}, err
	}
	uid := link.TelegramUserID
	at := link.LinkedAt
	return LinkStatus{
		Linked:         true,
		TelegramUserID: &uid,
		LinkedAt:       &at,
	}, nil
}

// UnlinkByTelegramUserID removes only the binding for this Telegram user (bot /unlink confirm).
// Pending personal deliveries for the linked NDR user are cancelled; history is retained.
func (s *Service) UnlinkByTelegramUserID(ctx context.Context, telegramUserID int64) (bool, error) {
	if telegramUserID == 0 {
		return false, nil
	}
	link, err := s.Store.GetTelegramLinkByTelegramUserID(ctx, telegramUserID)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	n, err := s.Store.DeleteTelegramLinkByTelegramUserID(ctx, telegramUserID)
	if err != nil {
		return false, err
	}
	if n > 0 {
		if _, cerr := s.Store.CancelPendingTelegramDeliveriesForUser(ctx, link.UserID); cerr != nil {
			return true, cerr
		}
		if cerr := s.withdrawConsent(ctx, link.UserID); cerr != nil {
			return true, cerr
		}
	}
	return n > 0, nil
}

func (s *Service) withdrawConsent(ctx context.Context, userID uuid.UUID) error {
	if s.Consent == nil {
		return nil
	}
	return s.Consent.WithdrawPersonalDataConsent(ctx, userID)
}

// NotificationSettingsView is the API-facing settings snapshot for the current user.
type NotificationSettingsView struct {
	TelegramLinked  bool
	TelegramEnabled bool
	MinSeverity     string
	CanReceive      bool
	Reason          string // empty when CanReceive; otherwise not_linked / disabled / unreachable
}

// GetNotificationSettings returns persisted settings or product defaults (no write on GET).
// User ID must come from the session — never from the request body.
func (s *Service) GetNotificationSettings(ctx context.Context, userID uuid.UUID) (NotificationSettingsView, error) {
	if userID == uuid.Nil {
		return NotificationSettingsView{}, ErrTokenInvalid
	}
	settings, err := s.loadSettings(ctx, userID)
	if err != nil {
		return NotificationSettingsView{}, err
	}
	link, linked, unreachable, err := s.linkState(ctx, userID)
	_ = link
	if err != nil {
		return NotificationSettingsView{}, err
	}
	return buildSettingsView(settings, linked, unreachable), nil
}

// UpdateNotificationSettings upserts settings for the authenticated user only.
// Transition telegram_enabled true→false cancels pending/retry deliveries for this user.
func (s *Service) UpdateNotificationSettings(
	ctx context.Context,
	userID uuid.UUID,
	telegramEnabled bool,
	minSeverity string,
) (NotificationSettingsView, error) {
	if userID == uuid.Nil {
		return NotificationSettingsView{}, ErrTokenInvalid
	}
	minSeverity = strings.TrimSpace(minSeverity)
	if _, ok := domain.ValidSeverities[minSeverity]; !ok {
		return NotificationSettingsView{}, ErrInvalidMinSeverity
	}

	prev, err := s.loadSettings(ctx, userID)
	if err != nil {
		return NotificationSettingsView{}, err
	}

	now := s.Now()
	saved, err := s.Store.UpsertUserNotificationSettings(ctx, domain.UserNotificationSettings{
		UserID:          userID,
		TelegramEnabled: telegramEnabled,
		MinSeverity:     minSeverity,
		CreatedAt:       now,
		UpdatedAt:       now,
	})
	if err != nil {
		return NotificationSettingsView{}, err
	}

	if prev.TelegramEnabled && !telegramEnabled {
		if _, cerr := s.Store.CancelPendingTelegramDeliveriesForUser(ctx, userID); cerr != nil {
			return NotificationSettingsView{}, cerr
		}
	}

	_, linked, unreachable, err := s.linkState(ctx, userID)
	if err != nil {
		return NotificationSettingsView{}, err
	}
	return buildSettingsView(saved, linked, unreachable), nil
}

func (s *Service) loadSettings(ctx context.Context, userID uuid.UUID) (domain.UserNotificationSettings, error) {
	settings, err := s.Store.GetUserNotificationSettings(ctx, userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.DefaultUserNotificationSettings(userID), nil
	}
	return settings, err
}

func (s *Service) hasLink(ctx context.Context, userID uuid.UUID) (bool, error) {
	_, linked, _, err := s.linkState(ctx, userID)
	return linked, err
}

func (s *Service) linkState(ctx context.Context, userID uuid.UUID) (domain.UserTelegramLink, bool, bool, error) {
	link, err := s.Store.GetTelegramLinkByUserID(ctx, userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.UserTelegramLink{}, false, false, nil
	}
	if err != nil {
		return domain.UserTelegramLink{}, false, false, err
	}
	return link, true, !domain.IsTelegramLinkReachable(&link), nil
}

func buildSettingsView(settings domain.UserNotificationSettings, linked, unreachable bool) NotificationSettingsView {
	view := NotificationSettingsView{
		TelegramLinked:  linked,
		TelegramEnabled: settings.TelegramEnabled,
		MinSeverity:     settings.MinSeverity,
	}
	switch {
	case !linked:
		view.CanReceive = false
		view.Reason = "not_linked"
	case unreachable:
		view.CanReceive = false
		view.Reason = "unreachable"
	case !settings.TelegramEnabled:
		view.CanReceive = false
		view.Reason = "disabled"
	default:
		view.CanReceive = true
	}
	return view
}

// ConsumeTelegramLinkToken is the internal method for a future /start TOKEN handler.
// It is not a public HTTP endpoint for arbitrary users.
func (s *Service) ConsumeTelegramLinkToken(
	ctx context.Context,
	rawToken string,
	telegramUserID, telegramChatID int64,
) (domain.UserTelegramLink, error) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" || telegramUserID == 0 || telegramChatID == 0 {
		return domain.UserTelegramLink{}, ErrTokenInvalid
	}

	hash := appauth.HashSessionToken(rawToken)
	now := s.Now()

	var out domain.UserTelegramLink
	err := s.Store.WithinTx(ctx, func(tx pgx.Tx) error {
		link, cerr := s.ConsumeInTx(ctx, tx, hash, telegramUserID, telegramChatID, now)
		if cerr != nil {
			return cerr
		}
		out = link
		return nil
	})
	if err != nil {
		return domain.UserTelegramLink{}, mapConsumeError(err)
	}
	return out, nil
}

func mapConsumeError(err error) error {
	switch {
	case errors.Is(err, pgx.ErrNoRows), errors.Is(err, postgres.ErrTokenNotFound):
		return ErrTokenInvalid
	case errors.Is(err, postgres.ErrTokenExpired):
		return ErrTokenExpired
	case errors.Is(err, postgres.ErrTokenAlreadyUsed):
		return ErrTokenAlreadyUsed
	case errors.Is(err, postgres.ErrTelegramUserTaken):
		return ErrTelegramUserTaken
	case errors.Is(err, postgres.ErrUserAlreadyLinked):
		return ErrUserAlreadyLinked
	default:
		return err
	}
}

func normalizeBotUsername(raw string) string {
	u := strings.TrimSpace(raw)
	u = strings.TrimPrefix(u, "@")
	u = strings.TrimPrefix(u, "https://t.me/")
	u = strings.TrimPrefix(u, "http://t.me/")
	u = strings.TrimPrefix(u, "t.me/")
	if i := strings.IndexAny(u, "/?#"); i >= 0 {
		u = u[:i]
	}
	return strings.TrimSpace(u)
}
