package auth

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/atlasopsec/auth/internal/db"
)

// SetAppRole gives a user an app role from Config.AppRoles, replacing any
// role they had. An empty role removes it. It's for seed scripts and admin
// tooling; there's no endpoint for it. by is who's making the change, for
// the security event log.
func (a *Auth) SetAppRole(ctx context.Context, userID uuid.UUID, role string, by Actor) error {
	if role == "" {
		if err := a.q.DeleteUserRole(ctx, userID); err != nil {
			return fmt.Errorf("auth: removing app role: %w", err)
		}
		a.adminEvent(ctx, by, Event{Type: EventAppRoleChanged, UserID: &userID, Metadata: map[string]string{"role": ""}})
		return nil
	}
	if !a.appRoles.Defines(role) {
		return fmt.Errorf("auth: %q isn't a role in Config.AppRoles", role)
	}
	err := a.q.SetUserRole(ctx, db.SetUserRoleParams{UserID: userID, Role: role, Now: a.now().UTC().Truncate(time.Microsecond)})
	if err != nil {
		return fmt.Errorf("auth: setting app role: %w", err)
	}
	a.adminEvent(ctx, by, Event{Type: EventAppRoleChanged, UserID: &userID, Metadata: map[string]string{"role": role}})
	return nil
}

// userCreated runs OnUserCreated and then AppRoleFor for a user being
// created in tx, and gives them the role AppRoleFor returns, in tx. It
// returns that role, for recordStartingRole once tx has committed.
func (a *Auth) userCreated(ctx context.Context, tx pgx.Tx, u User) (string, error) {
	if a.hooks.OnUserCreated != nil {
		if err := a.hooks.OnUserCreated(ctx, tx, u); err != nil {
			return "", fmt.Errorf("OnUserCreated hook: %w", err)
		}
	}
	if a.hooks.AppRoleFor == nil {
		return "", nil
	}
	role, err := a.hooks.AppRoleFor(ctx, tx, u)
	if err != nil {
		return "", fmt.Errorf("AppRoleFor hook: %w", err)
	}
	if role == "" {
		return "", nil
	}
	if !a.appRoles.Defines(role) {
		return "", fmt.Errorf("AppRoleFor hook: %q isn't a role in Config.AppRoles", role)
	}
	err = db.New(tx).SetUserRole(ctx, db.SetUserRoleParams{UserID: u.ID, Role: role, Now: a.now().UTC().Truncate(time.Microsecond)})
	if err != nil {
		return "", fmt.Errorf("giving the new user their app role: %w", err)
	}
	return role, nil
}

// recordStartingRole records the app role AppRoleFor gave a new user, once
// the transaction that created them has committed. No role records nothing.
func (a *Auth) recordStartingRole(ctx context.Context, by Actor, userID uuid.UUID, role string) {
	if role == "" {
		return
	}
	a.adminEvent(ctx, by, Event{Type: EventAppRoleChanged, UserID: &userID, Metadata: map[string]string{"role": role}})
}
