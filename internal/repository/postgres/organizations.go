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

// CreateOrganization inserts an organization (pool or tx via CreateOrganizationTx).
func (s *Store) CreateOrganization(ctx context.Context, org domain.Organization) (domain.Organization, error) {
	return s.CreateOrganizationTx(ctx, nil, org)
}

// CreateOrganizationTx inserts an organization inside an optional transaction.
func (s *Store) CreateOrganizationTx(ctx context.Context, tx pgx.Tx, org domain.Organization) (domain.Organization, error) {
	const q = `
INSERT INTO organizations (id, name, slug, status, owner_user_id, is_system, created_at, updated_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
RETURNING id, name, slug, status, owner_user_id, is_system, created_at, updated_at`
	row := querier(s, tx).QueryRow(ctx, q,
		org.ID, org.Name, org.Slug, org.Status, org.OwnerUserID, org.IsSystem, org.CreatedAt, org.UpdatedAt,
	)
	return scanOrganization(row)
}

// GetOrganizationByID loads an organization.
func (s *Store) GetOrganizationByID(ctx context.Context, id uuid.UUID) (domain.Organization, error) {
	const q = `
SELECT id, name, slug, status, owner_user_id, is_system, created_at, updated_at
FROM organizations WHERE id = $1`
	return scanOrganization(s.pool.QueryRow(ctx, q, id))
}

// GetOrganizationBySlug loads an organization by slug.
func (s *Store) GetOrganizationBySlug(ctx context.Context, slug string) (domain.Organization, error) {
	const q = `
SELECT id, name, slug, status, owner_user_id, is_system, created_at, updated_at
FROM organizations WHERE slug = $1`
	return scanOrganization(s.pool.QueryRow(ctx, q, slug))
}

// CreateMembership inserts a membership row.
func (s *Store) CreateMembership(ctx context.Context, m domain.OrganizationMembership) (domain.OrganizationMembership, error) {
	return s.CreateMembershipTx(ctx, nil, m)
}

// CreateMembershipTx inserts a membership inside an optional transaction.
func (s *Store) CreateMembershipTx(ctx context.Context, tx pgx.Tx, m domain.OrganizationMembership) (domain.OrganizationMembership, error) {
	const q = `
INSERT INTO organization_memberships (
    id, organization_id, user_id, role, status, created_at, updated_at, revoked_at
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
RETURNING id, organization_id, user_id, role, status, created_at, updated_at, revoked_at`
	row := querier(s, tx).QueryRow(ctx, q,
		m.ID, m.OrganizationID, m.UserID, m.Role, m.Status, m.CreatedAt, m.UpdatedAt, m.RevokedAt,
	)
	return scanMembership(row)
}

// GetActiveMembership returns an active membership for user+org.
func (s *Store) GetActiveMembership(ctx context.Context, orgID, userID uuid.UUID) (domain.OrganizationMembership, error) {
	const q = `
SELECT id, organization_id, user_id, role, status, created_at, updated_at, revoked_at
FROM organization_memberships
WHERE organization_id = $1 AND user_id = $2 AND status = 'active'`
	return scanMembership(s.pool.QueryRow(ctx, q, orgID, userID))
}

// ListActiveMembershipsByUserID returns active memberships with organization details for non-deleted orgs.
func (s *Store) ListActiveMembershipsByUserID(ctx context.Context, userID uuid.UUID) ([]domain.OrganizationMembership, []domain.Organization, error) {
	const q = `
SELECT m.id, m.organization_id, m.user_id, m.role, m.status, m.created_at, m.updated_at, m.revoked_at,
       o.id, o.name, o.slug, o.status, o.owner_user_id, o.is_system, o.created_at, o.updated_at
FROM organization_memberships m
INNER JOIN organizations o ON o.id = m.organization_id
WHERE m.user_id = $1
  AND m.status = 'active'
  AND o.status IN ('active', 'system')
ORDER BY EXISTS (
         SELECT 1 FROM devices d
         WHERE d.organization_id = o.id
           AND d.status <> 'revoked'
       ) DESC,
       o.is_system ASC,
       o.created_at ASC`

	rows, err := s.pool.Query(ctx, q, userID)
	if err != nil {
		return nil, nil, fmt.Errorf("list memberships: %w", err)
	}
	defer rows.Close()

	var memberships []domain.OrganizationMembership
	var orgs []domain.Organization
	for rows.Next() {
		var m domain.OrganizationMembership
		var o domain.Organization
		if err := rows.Scan(
			&m.ID, &m.OrganizationID, &m.UserID, &m.Role, &m.Status, &m.CreatedAt, &m.UpdatedAt, &m.RevokedAt,
			&o.ID, &o.Name, &o.Slug, &o.Status, &o.OwnerUserID, &o.IsSystem, &o.CreatedAt, &o.UpdatedAt,
		); err != nil {
			return nil, nil, err
		}
		memberships = append(memberships, m)
		orgs = append(orgs, o)
	}
	return memberships, orgs, rows.Err()
}

// ListOrganizationMembers returns active members of an organization.
func (s *Store) ListOrganizationMembers(ctx context.Context, orgID uuid.UUID) ([]domain.OrganizationMembership, []domain.User, error) {
	const q = `
SELECT m.id, m.organization_id, m.user_id, m.role, m.status, m.created_at, m.updated_at, m.revoked_at,
       u.id, u.name, u.nickname, u.login, u.is_active, u.created_at, u.updated_at
FROM organization_memberships m
INNER JOIN users u ON u.id = m.user_id
WHERE m.organization_id = $1 AND m.status = 'active'
ORDER BY m.created_at ASC`

	rows, err := s.pool.Query(ctx, q, orgID)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()

	var memberships []domain.OrganizationMembership
	var users []domain.User
	for rows.Next() {
		var m domain.OrganizationMembership
		var u domain.User
		if err := rows.Scan(
			&m.ID, &m.OrganizationID, &m.UserID, &m.Role, &m.Status, &m.CreatedAt, &m.UpdatedAt, &m.RevokedAt,
			&u.ID, &u.Name, &u.Nickname, &u.Login, &u.IsActive, &u.CreatedAt, &u.UpdatedAt,
		); err != nil {
			return nil, nil, err
		}
		memberships = append(memberships, m)
		users = append(users, u)
	}
	return memberships, users, rows.Err()
}

// UpdateMembershipRole changes role for an active membership.
func (s *Store) UpdateMembershipRole(ctx context.Context, orgID, userID uuid.UUID, role string, now time.Time) error {
	tag, err := s.pool.Exec(ctx, `
UPDATE organization_memberships
SET role = $3, updated_at = $4
WHERE organization_id = $1 AND user_id = $2 AND status = 'active'`,
		orgID, userID, role, now.UTC())
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return pgx.ErrNoRows
	}
	return nil
}

// RevokeMembership marks membership revoked.
func (s *Store) RevokeMembership(ctx context.Context, orgID, userID uuid.UUID, now time.Time) error {
	tag, err := s.pool.Exec(ctx, `
UPDATE organization_memberships
SET status = 'revoked', revoked_at = $3, updated_at = $3
WHERE organization_id = $1 AND user_id = $2 AND status = 'active'`,
		orgID, userID, now.UTC())
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return pgx.ErrNoRows
	}
	return nil
}

// EnsurePersonalOrganizationTx creates a personal org+OWNER membership if the user has none.
func (s *Store) EnsurePersonalOrganizationTx(ctx context.Context, tx pgx.Tx, user domain.User, now time.Time) (domain.Organization, domain.OrganizationMembership, error) {
	const findQ = `
SELECT o.id, o.name, o.slug, o.status, o.owner_user_id, o.is_system, o.created_at, o.updated_at
FROM organizations o
INNER JOIN organization_memberships m ON m.organization_id = o.id
WHERE m.user_id = $1 AND m.status = 'active' AND o.is_system = FALSE AND o.status = 'active'
ORDER BY o.created_at ASC
LIMIT 1`
	org, err := scanOrganization(querier(s, tx).QueryRow(ctx, findQ, user.ID))
	if err == nil {
		m, merr := scanMembership(querier(s, tx).QueryRow(ctx, `
SELECT id, organization_id, user_id, role, status, created_at, updated_at, revoked_at
FROM organization_memberships
WHERE organization_id = $1 AND user_id = $2 AND status = 'active'`, org.ID, user.ID))
		return org, m, merr
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return domain.Organization{}, domain.OrganizationMembership{}, err
	}

	name := user.Name
	if name == "" {
		name = user.Login
	}
	org = domain.Organization{
		ID:          uuid.New(),
		Name:        name + "'s Organization",
		Slug:        "user-" + uuidWithoutDashes(user.ID),
		Status:      domain.OrgStatusActive,
		OwnerUserID: &user.ID,
		IsSystem:    false,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	org, err = s.CreateOrganizationTx(ctx, tx, org)
	if err != nil {
		return domain.Organization{}, domain.OrganizationMembership{}, err
	}
	m := domain.OrganizationMembership{
		ID:             uuid.New(),
		OrganizationID: org.ID,
		UserID:         user.ID,
		Role:           domain.RoleOwner,
		Status:         domain.MembershipActive,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	m, err = s.CreateMembershipTx(ctx, tx, m)
	return org, m, err
}

func uuidWithoutDashes(id uuid.UUID) string {
	return fmt.Sprintf("%x", id[:])
}

type rowScanner interface {
	Scan(dest ...any) error
}

func querier(s *Store, tx pgx.Tx) interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Exec(ctx context.Context, sql string, arguments ...any) (interface{ RowsAffected() int64 }, error)
} {
	if tx != nil {
		return txQuerier{tx}
	}
	return poolQuerier{s}
}

type poolQuerier struct{ s *Store }

func (p poolQuerier) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return p.s.pool.QueryRow(ctx, sql, args...)
}
func (p poolQuerier) Exec(ctx context.Context, sql string, arguments ...any) (interface{ RowsAffected() int64 }, error) {
	tag, err := p.s.pool.Exec(ctx, sql, arguments...)
	return tag, err
}

type txQuerier struct{ tx pgx.Tx }

func (t txQuerier) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return t.tx.QueryRow(ctx, sql, args...)
}
func (t txQuerier) Exec(ctx context.Context, sql string, arguments ...any) (interface{ RowsAffected() int64 }, error) {
	tag, err := t.tx.Exec(ctx, sql, arguments...)
	return tag, err
}

func scanOrganization(row rowScanner) (domain.Organization, error) {
	var o domain.Organization
	err := row.Scan(&o.ID, &o.Name, &o.Slug, &o.Status, &o.OwnerUserID, &o.IsSystem, &o.CreatedAt, &o.UpdatedAt)
	if err != nil {
		return domain.Organization{}, err
	}
	return o, nil
}

func scanMembership(row rowScanner) (domain.OrganizationMembership, error) {
	var m domain.OrganizationMembership
	err := row.Scan(&m.ID, &m.OrganizationID, &m.UserID, &m.Role, &m.Status, &m.CreatedAt, &m.UpdatedAt, &m.RevokedAt)
	if err != nil {
		return domain.OrganizationMembership{}, err
	}
	return m, nil
}
