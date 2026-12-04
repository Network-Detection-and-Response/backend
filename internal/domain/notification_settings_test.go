package domain

import "testing"

func TestSeverityRankOrder(t *testing.T) {
	if SeverityRank(SeverityLow) >= SeverityRank(SeverityMedium) {
		t.Fatal("LOW must rank below MEDIUM")
	}
	if !MeetsMinSeverity(SeverityCritical, SeverityHigh) {
		t.Fatal("CRITICAL should meet HIGH threshold")
	}
	if MeetsMinSeverity(SeverityMedium, SeverityHigh) {
		t.Fatal("MEDIUM must not meet HIGH threshold")
	}
}

func TestPersonalTelegramNotifyEligible(t *testing.T) {
	settings := DefaultUserNotificationSettings([16]byte{})
	if !PersonalTelegramNotifyEligible(SeverityHigh, StatusOpen, settings) {
		t.Fatal("default settings should allow HIGH OPEN")
	}
	if PersonalTelegramNotifyEligible(SeverityMedium, StatusOpen, settings) {
		t.Fatal("default min HIGH should reject MEDIUM")
	}
	if PersonalTelegramNotifyEligible(SeverityCritical, StatusFalsePositive, settings) {
		t.Fatal("FALSE_POSITIVE must always be excluded")
	}
	settings.TelegramEnabled = false
	if PersonalTelegramNotifyEligible(SeverityCritical, StatusOpen, settings) {
		t.Fatal("disabled settings must reject")
	}
}

func TestDefaultUserNotificationSettings(t *testing.T) {
	s := DefaultUserNotificationSettings([16]byte{1})
	if !s.TelegramEnabled {
		t.Fatal("default telegram_enabled must be true")
	}
	if s.MinSeverity != SeverityHigh {
		t.Fatalf("default min_severity = %s, want HIGH", s.MinSeverity)
	}
}

func TestShouldEnqueuePersonalOutbox(t *testing.T) {
	if !ShouldEnqueuePersonalOutbox(StatusOpen) {
		t.Fatal("OPEN should enqueue personal outbox")
	}
	if ShouldEnqueuePersonalOutbox(StatusFalsePositive) {
		t.Fatal("FALSE_POSITIVE must not enqueue personal outbox")
	}
}
