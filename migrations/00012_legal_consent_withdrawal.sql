-- +goose Up
-- +goose StatementBegin
-- Keep acceptance history immutable, but allow a later grant of the same edition
-- after Telegram consent withdrawal. Withdrawal is recorded separately.

ALTER TABLE legal_acceptances
    DROP CONSTRAINT legal_acceptances_user_edition_uidx;

CREATE INDEX legal_acceptances_user_edition_idx
    ON legal_acceptances (user_id, document_edition_id, accepted_at DESC);

CREATE TABLE legal_consent_withdrawals (
    id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id              UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    document_type        TEXT NOT NULL
                             CHECK (document_type = 'personal_data_consent'),
    withdrawn_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    confirmation_method  TEXT NOT NULL
                             CHECK (confirmation_method IN ('telegram_unlink')),
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX legal_consent_withdrawals_user_type_idx
    ON legal_consent_withdrawals (user_id, document_type, withdrawn_at DESC);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS legal_consent_withdrawals;

DELETE FROM legal_acceptances a
USING legal_acceptances b
WHERE a.user_id = b.user_id
  AND a.document_edition_id = b.document_edition_id
  AND a.accepted_at < b.accepted_at;

ALTER TABLE legal_acceptances
    ADD CONSTRAINT legal_acceptances_user_edition_uidx UNIQUE (user_id, document_edition_id);

DROP INDEX IF EXISTS legal_acceptances_user_edition_idx;
-- +goose StatementEnd
