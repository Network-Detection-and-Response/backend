-- +goose Up
-- +goose StatementBegin
-- Versioned legal editions and immutable acceptance history.
-- Existing users remain valid: this migration does not require backfill acceptance.

CREATE TABLE legal_document_editions (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    document_type           TEXT NOT NULL
                                CHECK (document_type IN (
                                    'user_agreement',
                                    'privacy_policy',
                                    'personal_data_consent'
                                )),
    version                 TEXT NOT NULL,
    title                   TEXT NOT NULL,
    content                 TEXT NOT NULL,
    content_sha256          TEXT NOT NULL,
    effective_at            DATE NOT NULL,
    is_current              BOOLEAN NOT NULL DEFAULT FALSE,
    requires_reacceptance   BOOLEAN NOT NULL DEFAULT FALSE,
    required_at_registration BOOLEAN NOT NULL DEFAULT FALSE,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT legal_document_editions_type_version_uidx UNIQUE (document_type, version),
    CONSTRAINT legal_document_editions_hash_len CHECK (char_length(content_sha256) = 64),
    CONSTRAINT legal_document_editions_version_nonempty CHECK (char_length(version) BETWEEN 1 AND 32)
);

CREATE UNIQUE INDEX legal_document_editions_current_uidx
    ON legal_document_editions (document_type)
    WHERE is_current = TRUE;

CREATE TABLE legal_acceptances (
    id                     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id                UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    document_edition_id    UUID NOT NULL REFERENCES legal_document_editions(id),
    document_type          TEXT NOT NULL,
    document_version       TEXT NOT NULL,
    document_content_hash  TEXT NOT NULL,
    accepted_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    confirmation_method    TEXT NOT NULL
                               CHECK (confirmation_method IN (
                                   'registration_checkbox',
                                   'reaccept_checkbox',
                                   'telegram_link_consent'
                               )),
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT legal_acceptances_user_edition_uidx UNIQUE (user_id, document_edition_id),
    CONSTRAINT legal_acceptances_hash_len CHECK (char_length(document_content_hash) = 64)
);

CREATE INDEX legal_acceptances_user_type_idx
    ON legal_acceptances (user_id, document_type, accepted_at DESC);

CREATE INDEX legal_acceptances_edition_idx
    ON legal_acceptances (document_edition_id);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS legal_acceptances;
DROP TABLE IF EXISTS legal_document_editions;
-- +goose StatementEnd
