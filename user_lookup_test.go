package auth

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/atlasopsec/auth/internal/totp"
)

func TestUsers(t *testing.T) {
	t.Parallel()
	f := setupOrgs(t, Config{})
	ctx := context.Background()
	ada := f.user(t, "ada@example.com").User.ID
	grace := f.user(t, "grace@example.com").User.ID
	gone := f.user(t, "gone@example.com").User.ID
	if err := f.auth.DeleteUser(ctx, gone, Actor{}); err != nil {
		t.Fatal(err)
	}
	never := uuid.Must(uuid.NewV7())

	// A repeated ID, a deleted account, and an ID that was never a user.
	got, err := f.auth.Users(ctx, []uuid.UUID{ada, grace, ada, gone, never})
	if err != nil {
		t.Fatalf("Users() error = %v", err)
	}
	emails := map[uuid.UUID]string{}
	for id, u := range got {
		if u.ID != id || !u.EmailVerified || u.CreatedAt.IsZero() {
			t.Errorf("Users()[%v] = %+v, want the user with that ID, verified, with when it was made", id, u)
		}
		emails[id] = u.Email
	}
	want := map[uuid.UUID]string{ada: "ada@example.com", grace: "grace@example.com"}
	if diff := cmp.Diff(want, emails); diff != "" {
		t.Errorf("Users() emails (-want +got):\n%s", diff)
	}

	none, err := f.auth.Users(ctx, nil)
	if err != nil || none == nil || len(none) != 0 {
		t.Errorf("Users(nil) = %v, %v, want an empty map", none, err)
	}
}

func TestUsersRefusesMoreThanAPage(t *testing.T) {
	t.Parallel()
	f := setupOrgs(t, Config{})
	ctx := context.Background()
	ids := make([]uuid.UUID, MaxUserLookup)
	for i := range ids {
		ids[i] = uuid.Must(uuid.NewV7())
	}
	// The most different IDs, each given twice, is still one page.
	if _, err := f.auth.Users(ctx, append(ids, ids...)); err != nil {
		t.Errorf("Users(%d IDs, each twice) error = %v, want none", MaxUserLookup, err)
	}
	if _, err := f.auth.Users(ctx, append(ids, uuid.Must(uuid.NewV7()))); !errors.Is(err, ErrTooManyUsers) {
		t.Errorf("Users(%d IDs) error = %v, want ErrTooManyUsers", MaxUserLookup+1, err)
	}
}

func TestListUsers(t *testing.T) {
	t.Parallel()
	f := setupOrgs(t, Config{AppRoles: testAppRoles})
	ctx := context.Background()
	var ids []uuid.UUID
	for _, email := range []string{"ada@example.com", "grace@example.com", "edsger@example.com"} {
		u, err := f.auth.CreateUser(ctx, NewUser{Email: email}, Actor{})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, u.ID)
	}
	if err := f.auth.SetAppRole(ctx, ids[1], "support", Actor{}); err != nil {
		t.Fatal(err)
	}
	if err := f.auth.ImportTwoFactor(ctx, ids[2], totp.EncodeSecret(bytes.Repeat([]byte{7}, 20)), Actor{}); err != nil {
		t.Fatal(err)
	}
	// Set up but never confirmed: not on.
	if _, err := f.pool.Exec(ctx, `INSERT INTO auth.totp_secrets (user_id, secret_encrypted, created_at, updated_at) VALUES ($1, '\x00', now(), now())`, ids[0]); err != nil {
		t.Fatal(err)
	}

	type row struct {
		Email     string
		Role      string
		TwoFactor bool
	}
	rows := func(us []UserSummary) []row {
		var out []row
		for _, u := range us {
			if u.ID == uuid.Nil || u.CreatedAt.IsZero() || !u.EmailVerified {
				t.Errorf("ListUsers() gave %+v, want a whole user", u.User)
			}
			out = append(out, row{u.Email, u.AppRole, u.TwoFactorEnabled})
		}
		return out
	}

	// Two at a time, in the order the accounts were made.
	first, err := f.auth.ListUsers(ctx, uuid.Nil, 2)
	if err != nil {
		t.Fatalf("ListUsers() error = %v", err)
	}
	want := []row{{"ada@example.com", "", false}, {"grace@example.com", "support", false}}
	if diff := cmp.Diff(want, rows(first)); diff != "" {
		t.Errorf("first page (-want +got):\n%s", diff)
	}
	rest, err := f.auth.ListUsers(ctx, first[len(first)-1].ID, 2)
	if err != nil {
		t.Fatalf("ListUsers() error = %v", err)
	}
	if diff := cmp.Diff([]row{{"edsger@example.com", "", true}}, rows(rest)); diff != "" {
		t.Errorf("second page (-want +got):\n%s", diff)
	}

	// A limit out of range asks for a whole page.
	for _, limit := range []int{0, -1, MaxUserLookup + 1} {
		all, err := f.auth.ListUsers(ctx, uuid.Nil, limit)
		if err != nil || len(all) != 3 {
			t.Errorf("ListUsers(limit %d) = %d users, %v; want all 3", limit, len(all), err)
		}
	}
}
