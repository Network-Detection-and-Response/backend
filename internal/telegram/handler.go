package telegram

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"unicode/utf8"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	telegramsvc "github.com/Network-Detection-and-Response/backend/internal/service/telegram"
)

const maxInboundTextBytes = 512

// Linker is the account-linking surface used by bot commands.
type Linker interface {
	ConsumeTelegramLinkToken(ctx context.Context, rawToken string, telegramUserID, telegramChatID int64) (domain.UserTelegramLink, error)
	GetLinkStatusByTelegramUserID(ctx context.Context, telegramUserID int64) (telegramsvc.LinkStatus, error)
	UnlinkByTelegramUserID(ctx context.Context, telegramUserID int64) (bool, error)
}

// Messenger sends replies to a Telegram chat.
type Messenger interface {
	SendMessage(ctx context.Context, chatID int64, text string) error
}

// Handler routes inbound Telegram messages to NDR commands.
type Handler struct {
	Linker  Linker
	Out     Messenger
	Log     *slog.Logger
	BotUser string // optional username without @, used to strip /cmd@bot
}

// NewHandler builds a command handler bound to the linking service.
func NewHandler(svc *telegramsvc.Service, out Messenger, log *slog.Logger, botUsername string) *Handler {
	return &Handler{
		Linker:  svc,
		Out:     out,
		Log:     log,
		BotUser: strings.TrimPrefix(strings.TrimSpace(botUsername), "@"),
	}
}

// HandleUpdate processes a single update. Caller owns update_id / offset tracking.
func (h *Handler) HandleUpdate(ctx context.Context, upd Update) {
	msg := upd.Message
	if msg == nil || msg.From == nil {
		return
	}
	if msg.From.IsBot {
		return
	}
	chatID := msg.Chat.ID
	userID := msg.From.ID
	if chatID == 0 || userID == 0 {
		return
	}

	text := strings.TrimSpace(msg.Text)
	if text == "" {
		return
	}
	if len(text) > maxInboundTextBytes || !utf8.ValidString(text) {
		_ = h.reply(ctx, chatID, msgUnknown)
		return
	}

	cmd, arg := parseCommand(text, h.BotUser)
	if cmd == "" {
		_ = h.reply(ctx, chatID, msgUnknown)
		return
	}

	var reply string
	switch cmd {
	case "start":
		reply = h.handleStart(ctx, userID, chatID, arg)
	case "help":
		reply = msgHelp
	case "status":
		reply = h.handleStatus(ctx, userID)
	case "unlink":
		reply = h.handleUnlink(ctx, userID, arg)
	default:
		reply = msgUnknown
	}
	if err := h.reply(ctx, chatID, reply); err != nil && h.Log != nil {
		h.Log.Warn("telegram_reply_failed", "error", err.Error())
	}
}

func (h *Handler) handleStart(ctx context.Context, telegramUserID, chatID int64, arg string) string {
	arg = strings.TrimSpace(arg)
	if arg == "" {
		return msgWelcome
	}
	if strings.ContainsAny(arg, " \t\n\r") || len(arg) > 64 {
		return msgTokenInvalid
	}

	_, err := h.Linker.ConsumeTelegramLinkToken(ctx, arg, telegramUserID, chatID)
	if err == nil {
		return msgLinkedOK
	}
	switch {
	case errors.Is(err, telegramsvc.ErrTokenExpired):
		return msgTokenExpired
	case errors.Is(err, telegramsvc.ErrTokenAlreadyUsed):
		return msgTokenUsed
	case errors.Is(err, telegramsvc.ErrTelegramUserTaken):
		return msgConflictTG
	case errors.Is(err, telegramsvc.ErrUserAlreadyLinked), errors.Is(err, telegramsvc.ErrAlreadyLinked):
		return msgConflictUser
	case errors.Is(err, telegramsvc.ErrTokenInvalid):
		return msgTokenInvalid
	default:
		if h.Log != nil {
			h.Log.Warn("telegram_start_failed", "error", err.Error())
		}
		return msgInternal
	}
}

func (h *Handler) handleStatus(ctx context.Context, telegramUserID int64) string {
	st, err := h.Linker.GetLinkStatusByTelegramUserID(ctx, telegramUserID)
	if err != nil {
		if h.Log != nil {
			h.Log.Warn("telegram_status_failed", "error", err.Error())
		}
		return msgInternal
	}
	if st.Linked {
		return msgStatusLinked
	}
	return msgStatusUnlinked
}

func (h *Handler) handleUnlink(ctx context.Context, telegramUserID int64, arg string) string {
	arg = strings.ToLower(strings.TrimSpace(arg))
	if arg != "confirm" {
		return msgUnlinkNeedConfirm
	}
	removed, err := h.Linker.UnlinkByTelegramUserID(ctx, telegramUserID)
	if err != nil {
		if h.Log != nil {
			h.Log.Warn("telegram_unlink_failed", "error", err.Error())
		}
		return msgInternal
	}
	if !removed {
		return msgUnlinkNone
	}
	return msgUnlinkOK
}

func (h *Handler) reply(ctx context.Context, chatID int64, text string) error {
	if h.Out == nil {
		return nil
	}
	return h.Out.SendMessage(ctx, chatID, text)
}

// parseCommand extracts /cmd[@bot] and the remainder argument.
func parseCommand(text, botUsername string) (cmd, arg string) {
	if !strings.HasPrefix(text, "/") {
		return "", ""
	}
	parts := strings.SplitN(text, " ", 2)
	head := parts[0]
	if len(parts) == 2 {
		arg = strings.TrimSpace(parts[1])
	}
	head = strings.TrimPrefix(head, "/")
	if at := strings.IndexByte(head, '@'); at >= 0 {
		mention := head[at+1:]
		head = head[:at]
		if botUsername != "" && !strings.EqualFold(mention, botUsername) {
			return "", ""
		}
	}
	cmd = strings.ToLower(strings.TrimSpace(head))
	if cmd == "" {
		return "", ""
	}
	return cmd, arg
}
