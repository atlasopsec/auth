package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// userID is the ID of the user with this email.
func (f fixture) userID(t *testing.T, email string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := f.pool.QueryRow(context.Background(), `SELECT id FROM auth.users WHERE email = $1`, email).Scan(&id); err != nil {
		t.Fatalf("finding %s: %v", email, err)
	}
	return id
}

// appRoleOf is the user's app role, or "" for none.
func (f fixture) appRoleOf(t *testing.T, userID uuid.UUID) string {
	t.Helper()
	var role string
	err := f.pool.QueryRow(context.Background(), `SELECT role FROM auth.user_roles WHERE user_id = $1`, userID).Scan(&role)
	if errors.Is(err, pgx.ErrNoRows) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return role
}

// roleEvents are the app_role_changed events about a user, as "role" or
// "role by <actor>".
func (f fixture) roleEvents(t *testing.T, userID uuid.UUID) []string {
	t.Helper()
	var got []string
	for _, e := range f.eventsOf(t, userID) {
		if e.Type != EventAppRoleChanged {
			continue
		}
		s := e.Metadata["role"]
		if e.ActorID != nil {
			s += " by " + e.ActorID.String()
		}
		got = append(got, s)
	}
	return got
}

// rolesHook reads the role a new user starts with from a project's own
// table, public.starting_roles, through the sign-up's transaction.
var rolesHook = Hooks{AppRoleFor: func(ctx context.Context, tx pgx.Tx, u User) (string, error) {
	var role string
	err := tx.QueryRow(ctx, `SELECT role FROM public.starting_roles WHERE email = lower($1)`, u.Email).Scan(&role)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return role, err
}}

func createStartingRoles(t *testing.T, f fixture, rows map[string]string) {
	t.Helper()
	ctx := context.Background()
	if _, err := f.pool.Exec(ctx, `CREATE TABLE public.starting_roles (email text PRIMARY KEY, role text NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for email, role := range rows {
		if _, err := f.pool.Exec(ctx, `INSERT INTO public.starting_roles (email, role) VALUES ($1, $2)`, email, role); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAppRoleForAtSignUp(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name            string
		allowUnverified bool
	}{
		{name: "verify first"},
		{name: "unverified login allowed", allowUnverified: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := setupWith(t, Config{Hooks: rolesHook, AppRoles: testAppRoles, AllowUnverifiedLogin: tt.allowUnverified})
			createStartingRoles(t, f, map[string]string{testEmail: "auditor"})

			f.do(t, http.MethodPost, "/v1/users", credentials(testEmail, testPassword, "web"))
			f.do(t, http.MethodPost, "/v1/users", credentials("grace@example.com", testPassword, "web"))

			ada, grace := f.userID(t, testEmail), f.userID(t, "grace@example.com")
			if got := f.appRoleOf(t, ada); got != "auditor" {
				t.Errorf("role = %q, want auditor, from the hook", got)
			}
			if got := f.roleEvents(t, ada); len(got) != 1 || got[0] != "auditor" {
				t.Errorf("role events = %q, want one app_role_changed to auditor, with no actor", got)
			}
			if got := f.appRoleOf(t, grace); got != "" {
				t.Errorf("role = %q, want none: the hook gave grace none", got)
			}
			if got := f.roleEvents(t, grace); len(got) != 0 {
				t.Errorf("role events = %q, want none for a user given no role", got)
			}
		})
	}
}

func TestAppRoleForWithProvider(t *testing.T) {
	t.Parallel()
	f := setupOAuth(t, Config{Hooks: rolesHook})
	createStartingRoles(t, f.fixture, map[string]string{testEmail: "support"})

	l := loginOf(t, f.googleSignIn(t, ada("g-1")))
	if got := f.appRoleOf(t, l.User.ID); got != "support" {
		t.Errorf("role = %q, want support, from the hook", got)
	}
	if got := f.roleEvents(t, l.User.ID); len(got) != 1 || got[0] != "support" {
		t.Errorf("role events = %q, want one app_role_changed to support", got)
	}

	// Signing in again isn't creating a user: the hook doesn't run.
	if _, err := f.pool.Exec(context.Background(), `UPDATE public.starting_roles SET role = 'auditor'`); err != nil {
		t.Fatal(err)
	}
	loginOf(t, f.googleSignIn(t, ada("g-1")))
	if got := f.appRoleOf(t, l.User.ID); got != "support" {
		t.Errorf("after signing in again, role = %q, want support still", got)
	}
}

func TestAppRoleForFromCode(t *testing.T) {
	t.Parallel()
	f := setupWith(t, Config{Hooks: rolesHook, AppRoles: testAppRoles})
	createStartingRoles(t, f, map[string]string{testEmail: "support"})
	admin, err := f.auth.CreateUser(context.Background(), NewUser{Email: "admin-tool@example.com"}, Actor{})
	if err != nil {
		t.Fatal(err)
	}
	adminID := admin.ID

	u, err := f.auth.CreateUser(context.Background(), NewUser{Email: testEmail}, Actor{UserID: &adminID})
	if err != nil {
		t.Fatalf("CreateUser() error = %v", err)
	}
	if got := f.appRoleOf(t, u.ID); got != "support" {
		t.Errorf("role = %q, want support, from the hook", got)
	}
	want := "support by " + adminID.String()
	if got := f.roleEvents(t, u.ID); len(got) != 1 || got[0] != want {
		t.Errorf("role events = %q, want %q: CreateUser's actor", got, want)
	}
}

func TestAppRoleForRefusals(t *testing.T) {
	t.Parallel()
	failing := errors.New("roles table unavailable")
	for _, tt := range []struct {
		name string
		hook func(context.Context, pgx.Tx, User) (string, error)
		// wantIs is an error CreateUser's must be; otherwise it must
		// only fail.
		wantIs error
	}{
		{
			name: "not allowed",
			hook: func(context.Context, pgx.Tx, User) (string, error) {
				return "", fmt.Errorf("no invitation: %w", ErrSignUpNotAllowed)
			},
			wantIs: ErrSignUpNotAllowed,
		},
		{
			name: "a role that isn't in AppRoles",
			hook: func(context.Context, pgx.Tx, User) (string, error) { return "owner", nil },
		},
		{
			name: "the hook fails",
			hook: func(context.Context, pgx.Tx, User) (string, error) { return "", failing },
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var profiles bool
			hooks := Hooks{
				// OnUserCreated's rows go with the user when AppRoleFor
				// refuses: both run in one transaction.
				OnUserCreated: func(ctx context.Context, tx pgx.Tx, u User) error {
					profiles = true
					_, err := tx.Exec(ctx, `INSERT INTO public.profiles (user_id) VALUES ($1)`, u.ID)
					return err
				},
				AppRoleFor: tt.hook,
			}
			f := setupWith(t, Config{Hooks: hooks, AppRoles: testAppRoles})
			if _, err := f.pool.Exec(context.Background(), `CREATE TABLE public.profiles (user_id uuid PRIMARY KEY)`); err != nil {
				t.Fatal(err)
			}

			_, err := f.auth.CreateUser(context.Background(), NewUser{Email: testEmail}, Actor{})
			if err == nil {
				t.Fatal("CreateUser() succeeded, want the hook's refusal")
			}
			if tt.wantIs != nil && !errors.Is(err, tt.wantIs) {
				t.Errorf("CreateUser() error = %v, want %v", err, tt.wantIs)
			}
			if !profiles {
				t.Error("OnUserCreated didn't run before AppRoleFor")
			}
			if n := f.userCount(t); n != 0 {
				t.Errorf("%d users, want none: the refusal must undo the sign-up", n)
			}
			var n int
			if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM public.profiles`).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n != 0 {
				t.Errorf("%d profiles, want none: OnUserCreated's rows must go with the user", n)
			}

			// A refused sign-up by email answers as an accepted one does.
			res := f.do(t, http.MethodPost, "/v1/users", credentials("grace@example.com", testPassword, "web"))
			if res.status != http.StatusAccepted {
				t.Errorf("sign-up status = %d, want 202 whatever the hook did", res.status)
			}
			if n := f.userCount(t); n != 0 {
				t.Errorf("%d users after a sign-up the hook refused, want none", n)
			}
			if strings.Contains(f.logs.String(), "grace@example.com") {
				t.Errorf("logs contain the refused email address:\n%s", f.logs.String())
			}
		})
	}
}
