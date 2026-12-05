package auth

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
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
