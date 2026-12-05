package auth

import (
	"context"
	"errors"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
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
