package domain

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestSelectEligibleRecipients(t *testing.T) {
	u1 := uuid.New()
	u2 := uuid.New()
	candidates := []DeliveryRecipientCandidate{
		{UserID: u1, ChatID: 101, Settings: UserNotificationSettings{UserID: u1, TelegramEnabled: true, MinSeverity: SeverityHigh}},
		{UserID: u2, ChatID: 102, Settings: UserNotificationSettings{UserID: u2, TelegramEnabled: true, MinSeverity: SeverityCritical}},
		{UserID: uuid.New(), ChatID: 0, Settings: DefaultUserNotificationSettings(uuid.New())},
		{UserID: uuid.New(), ChatID: 103, Settings: UserNotificationSettings{TelegramEnabled: false, MinSeverity: SeverityLow}},
	}
	got := SelectEligibleRecipients(SeverityHigh, StatusOpen, candidates)
	if len(got) != 1 || got[0].UserID != u1 {
		t.Fatalf("expected only u1 above HIGH threshold, got %+v", got)
	}
}

func TestDeliverySendAllowedRejectsStaleChatAndUnlink(t *testing.T) {
	userID := uuid.New()
	d := TelegramNotificationDelivery{
		UserID: userID, ChatID: 42, Status: DeliveryStatusPending,
	}
	settings := DefaultUserNotificationSettings(userID)
	link := &UserTelegramLink{UserID: userID, TelegramChatID: 42}

	if !DeliverySendAllowed(d, true, link, settings, SeverityCritical, StatusOpen) {
		t.Fatal("expected allowed for matching link")
	}
	stale := *link
	stale.TelegramChatID = 99
	if DeliverySendAllowed(d, true, &stale, settings, SeverityCritical, StatusOpen) {
		t.Fatal("stale chat_id must be rejected")
	}
	if DeliverySendAllowed(d, true, nil, settings, SeverityCritical, StatusOpen) {
		t.Fatal("missing link must be rejected")
	}
	if DeliverySendAllowed(d, false, link, settings, SeverityCritical, StatusOpen) {
		t.Fatal("inactive user must be rejected")
	}
	disabled := settings
	disabled.TelegramEnabled = false
	if DeliverySendAllowed(d, true, link, disabled, SeverityCritical, StatusOpen) {
		t.Fatal("disabled settings must be rejected")
	}
	sent := d
	sent.Status = DeliveryStatusSent
	if DeliverySendAllowed(sent, true, link, settings, SeverityCritical, StatusOpen) {
		t.Fatal("sent delivery must not be re-sent")
	}
	blocked := time.Now().UTC()
	unreachable := *link
	unreachable.DeliveryBlockedAt = &blocked
	if DeliverySendAllowed(d, true, &unreachable, settings, SeverityCritical, StatusOpen) {
		t.Fatal("unreachable link must not be allowed")
	}
}

func TestPersonalSendRetryExhausted(t *testing.T) {
	now := time.Now().UTC()
	if !PersonalSendRetryExhausted(8, 8, now.Add(-time.Minute), now, 24*time.Hour) {
		t.Fatal("max attempts should exhaust")
	}
	if !PersonalSendRetryExhausted(1, 8, now.Add(-25*time.Hour), now, 24*time.Hour) {
		t.Fatal("max age should exhaust")
	}
	if PersonalSendRetryExhausted(1, 8, now.Add(-time.Minute), now, 24*time.Hour) {
		t.Fatal("should still retry")
	}
}

func TestIsDeliveryCancelable(t *testing.T) {
	if !IsDeliveryCancelable(DeliveryStatusPending) || !IsDeliveryCancelable(DeliveryStatusRetry) {
		t.Fatal("pending/retry must be cancelable")
	}
	for _, s := range []string{DeliveryStatusSending, DeliveryStatusSent, DeliveryStatusCancelled, DeliveryStatusDead} {
		if IsDeliveryCancelable(s) {
			t.Fatalf("%s must not be cancelable via bulk disable/unlink", s)
		}
	}
}
