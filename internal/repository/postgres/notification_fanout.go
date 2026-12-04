package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/domain"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// FanoutResult describes one successful outbox fan-out transaction.
type FanoutResult struct {
	OutboxID          uuid.UUID
	IncidentID        uuid.UUID
	DeliveriesCreated int
}

// FanoutNextOutboxEvent claims one pending/failed outbox row with FOR UPDATE SKIP LOCKED,
// creates eligible telegram_notification_deliveries, and marks the outbox processed —
// all inside a single transaction. Returns ok=false when no work is available.
func (s *Store) FanoutNextOutboxEvent(ctx context.Context, workerID string) (result FanoutResult, ok bool, err error) {
	err = s.WithinTx(ctx, func(tx pgx.Tx) error {
		ev, claimed, cerr := s.claimOutboxEventTx(ctx, tx, workerID)
		if cerr != nil {
			return cerr
		}
		if !claimed {
			ok = false
			return nil
		}
		if s.FanoutInterrupt != nil {
			if herr := s.FanoutInterrupt(ctx); herr != nil {
				return herr
			}
		}

		inc, ierr := s.getIncidentByIDQuerier(ctx, tx, ev.IncidentID)
		if ierr != nil {
			if errors.Is(ierr, pgx.ErrNoRows) {
				if ferr := s.failOutboxTx(ctx, tx, ev.ID, "incident not found for outbox event"); ferr != nil {
					return ferr
				}
				result = FanoutResult{OutboxID: ev.ID, IncidentID: ev.IncidentID}
				ok = true
				return nil
			}
			return ierr
		}

		candidates, lerr := s.ListDeliveryRecipientCandidates(ctx, tx)
		if lerr != nil {
			return lerr
		}
		eligible := domain.SelectEligibleRecipients(inc.Severity, inc.Status, candidates)
		created, ierr := s.InsertTelegramDeliveriesIgnoreDuplicates(ctx, tx, inc.ID, eligible)
		if ierr != nil {
			return ierr
		}
		if err := s.markOutboxProcessedTx(ctx, tx, ev.ID); err != nil {
			return err
		}
		result = FanoutResult{
			OutboxID:          ev.ID,
			IncidentID:        inc.ID,
			DeliveriesCreated: created,
		}
		ok = true
		return nil
	})
	return result, ok, err
}

func (s *Store) claimOutboxEventTx(
	ctx context.Context,
	tx pgx.Tx,
	workerID string,
) (domain.IncidentNotificationOutbox, bool, error) {
	if workerID == "" {
		workerID = "fanout"
	}
	now := time.Now().UTC()
	const q = `
WITH next_row AS (
    SELECT id
    FROM incident_notification_outbox
    WHERE status IN ('pending', 'failed')
      AND next_attempt_at <= $1
    ORDER BY created_at ASC
    FOR UPDATE SKIP LOCKED
    LIMIT 1
)
UPDATE incident_notification_outbox o
SET status = $2,
    attempts = o.attempts + 1,
    locked_at = $1,
    locked_by = $3,
    last_error = NULL,
    updated_at = $1
FROM next_row
WHERE o.id = next_row.id
RETURNING o.id, o.incident_id, o.event_type, o.payload, o.status, o.attempts,
          o.next_attempt_at, o.locked_at, o.locked_by, o.processed_at, o.last_error,
          o.created_at, o.updated_at`

	var out domain.IncidentNotificationOutbox
	err := tx.QueryRow(ctx, q, now, domain.OutboxStatusProcessing, workerID).Scan(
		&out.ID, &out.IncidentID, &out.EventType, &out.Payload, &out.Status, &out.Attempts,
		&out.NextAttemptAt, &out.LockedAt, &out.LockedBy, &out.ProcessedAt, &out.LastError,
		&out.CreatedAt, &out.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.IncidentNotificationOutbox{}, false, nil
	}
	if err != nil {
		return domain.IncidentNotificationOutbox{}, false, fmt.Errorf("claim outbox: %w", err)
	}
	return out, true, nil
}

func (s *Store) markOutboxProcessedTx(ctx context.Context, tx pgx.Tx, outboxID uuid.UUID) error {
	now := time.Now().UTC()
	tag, err := tx.Exec(ctx, `
UPDATE incident_notification_outbox
SET status = $2,
    processed_at = $3,
    locked_at = NULL,
    locked_by = NULL,
    last_error = NULL,
    updated_at = $3
WHERE id = $1`, outboxID, domain.OutboxStatusProcessed, now)
	if err != nil {
		return fmt.Errorf("mark outbox processed: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("mark outbox processed: expected 1 row, got %d", tag.RowsAffected())
	}
	return nil
}

func (s *Store) failOutboxTx(ctx context.Context, tx pgx.Tx, outboxID uuid.UUID, msg string) error {
	now := time.Now().UTC()
	_, err := tx.Exec(ctx, `
UPDATE incident_notification_outbox
SET status = $2,
    last_error = $3,
    locked_at = NULL,
    locked_by = NULL,
    next_attempt_at = $4,
    updated_at = $4
WHERE id = $1`, outboxID, domain.OutboxStatusFailed, msg, now)
	if err != nil {
		return fmt.Errorf("mark outbox failed: %w", err)
	}
	// Treat missing incident as handled work so the worker moves on.
	return nil
}

func (s *Store) getIncidentByIDQuerier(ctx context.Context, q queryRower, id uuid.UUID) (domain.Incident, error) {
	const sql = `
SELECT id, flow_id, created_at, src_ip, src_mac::text, dst_ip, dst_mac::text,
       attack_class, severity, status, ml_confidence,
       agent_verdict, recommended_action, context_summary
FROM incidents
WHERE id = $1`

	var inc domain.Incident
	var srcMAC, dstMAC *string
	err := q.QueryRow(ctx, sql, id).Scan(
		&inc.ID, &inc.FlowID, &inc.CreatedAt, &inc.SrcIP, &srcMAC, &inc.DstIP, &dstMAC,
		&inc.AttackClass, &inc.Severity, &inc.Status, &inc.MLConfidence,
		&inc.AgentVerdict, &inc.RecommendedAction, &inc.ContextSummary,
	)
	if err != nil {
		return domain.Incident{}, err
	}
	inc.SrcMAC = srcMAC
	inc.DstMAC = dstMAC
	return inc, nil
}

// ResetOutboxToPending is a test helper to re-queue a processed/failed event.
func (s *Store) ResetOutboxToPending(ctx context.Context, outboxID uuid.UUID) error {
	_, err := s.pool.Exec(ctx, `
UPDATE incident_notification_outbox
SET status = $2,
    processed_at = NULL,
    locked_at = NULL,
    locked_by = NULL,
    last_error = NULL,
    next_attempt_at = $3,
    updated_at = $3
WHERE id = $1`, outboxID, domain.OutboxStatusPending, time.Now().UTC())
	return err
}
