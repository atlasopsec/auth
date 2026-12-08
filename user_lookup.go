package auth

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"

	"github.com/atlasopsec/auth/internal/db"
)

// MaxUserLookup is the most different IDs Users takes in one call: a page
// of a project's list at the API standard's largest size.
const MaxUserLookup = 100

// ErrTooManyUsers means Users was given more than MaxUserLookup different
// IDs. Ask a page at a time.
var ErrTooManyUsers = errors.New("auth: too many users to look up at once")

// Users returns the users with these IDs, keyed by ID, so a project can show
// who did something, such as the email of whoever wrote a record its own
// table points at with auth.users(id). An ID with no user, because the
// account was deleted or never existed, is left out of the map, so check
// that each is there. IDs may repeat. No IDs is an empty map and no query.
//
// Like the other calls from code (CreateUser and the rest), it trusts its
// caller: there's no endpoint, and who may see another user's email is the
// project's to decide, behind its own permission.
func (a *Auth) Users(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]User, error) {
	unique := make([]uuid.UUID, 0, len(ids))
	seen := make(map[uuid.UUID]bool, len(ids))
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			unique = append(unique, id)
		}
	}
	if len(unique) > MaxUserLookup {
		return nil, ErrTooManyUsers
	}
	users := make(map[uuid.UUID]User, len(unique))
	if len(unique) == 0 {
		return users, nil
	}
	rows, err := a.q.ListUsersByIDs(ctx, unique)
	if err != nil {
		return nil, fmt.Errorf("auth: looking up users: %w", err)
	}
	for _, r := range rows {
		users[r.ID] = userFromRow(r)
	}
	return users, nil
}

// UserSummary is a user as a project's own list of its users shows them:
// who they are, the app role they have, and whether they have 2FA on.
type UserSummary struct {
	User
	// AppRole is their role from Config.AppRoles, or "" for none.
	AppRole string
	// TwoFactorEnabled is whether they have set up 2FA.
	TwoFactorEnabled bool
}

// ListUsers returns a page of users, in the order their accounts were made:
// those whose ID is after after (uuid.Nil for the first page), at most limit
// of them. A limit under 1 or over MaxUserLookup asks for MaxUserLookup. For
// the next page, pass the last user's ID; a page shorter than the limit is
// the last.
//
// Like Users, it trusts its caller: there's no endpoint, and who may see the
// list is the project's to decide, behind its own permission.
func (a *Auth) ListUsers(ctx context.Context, after uuid.UUID, limit int) ([]UserSummary, error) {
	if limit < 1 || limit > MaxUserLookup {
		limit = MaxUserLookup
	}
	rows, err := a.q.ListUsersAfter(ctx, db.ListUsersAfterParams{After: after, MaxRows: int32(limit)})
	if err != nil {
		return nil, fmt.Errorf("auth: listing users: %w", err)
	}
	users := make([]UserSummary, 0, len(rows))
	for _, r := range rows {
		s := UserSummary{User: userFromRow(r.AuthUser), TwoFactorEnabled: r.TwoFactorEnabled}
		if r.AppRole != nil {
			s.AppRole = *r.AppRole
		}
		users = append(users, s)
	}
	return users, nil
}
