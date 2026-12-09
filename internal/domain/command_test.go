package domain

import "testing"

func TestCommandTransitions(t *testing.T) {
	if err := CanAckCommand(CommandStatusPending); err != nil {
		t.Fatal(err)
	}
	if err := CanAckCommand(CommandStatusSucceeded); err == nil {
		t.Fatal("acked terminal")
	}
	if err := CanMarkRunning(CommandStatusPending); err == nil {
		t.Fatal("must ack first")
	}
	if err := CanMarkRunning(CommandStatusAcked); err != nil {
		t.Fatal(err)
	}
	if err := CanCompleteCommand(CommandStatusRunning); err != nil {
		t.Fatal(err)
	}
	if err := CanCancelCommand(CommandStatusRunning); err == nil {
		t.Fatal("cannot cancel running")
	}
	if err := CanCancelCommand(CommandStatusPending); err != nil {
		t.Fatal(err)
	}
	if !IsTerminalCommandStatus(CommandStatusExpired) {
		t.Fatal("expired terminal")
	}
}
