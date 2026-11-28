package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/atlasopsec/auth/rbac"
)

// permissionRoles add a role with every permission to testAppRoles.
var permissionRoles = rbac.Roles{
	"admin":   {rbac.All},
	"support": {"users:read", "users:ban"},
	"auditor": {"users:read"},
}

func (f accessFixture) myPermissions(t *testing.T, tok string) (int, []string) {
	t.Helper()
	res := f.do(t, http.MethodGet, "/v1/users/me/permissions", "", withToken(tok))
	if res.status != http.StatusOK {
		return res.status, nil
	}
	var list struct {
		Data []struct {
			Name string `json:"name"`
		} `json:"data"`
		NextCursor *string `json:"next_cursor"`
	}
	if err := json.Unmarshal(res.body, &list); err != nil {
		t.Fatal(err)
	}
	if list.Data == nil || list.NextCursor != nil {
		t.Errorf("body = %s, want a data array and a null next_cursor", res.body)
	}
	names := []string{}
	for _, p := range list.Data {
		names = append(names, p.Name)
	}
	return res.status, names
}

func TestMyPermissions(t *testing.T) {
	t.Parallel()
	f := setupAccessWith(t, Config{AllowUnverifiedLogin: true, OrgRoles: testOrgRoles, AppRoles: permissionRoles})

	for _, tc := range []struct {
		role string
		want []string
	}{
		{role: "", want: []string{}},
		{role: "auditor", want: []string{"users:read"}},
		{role: "support", want: []string{"users:ban", "users:read"}},
		// "*" is shown as each permission a role names, never as "*".
		{role: "admin", want: []string{"users:ban", "users:read"}},
	} {
		t.Run("role "+tc.role, func(t *testing.T) {
			u := f.signUp(t, "user-"+tc.role+"@example.com")
			if tc.role != "" {
				if err := f.auth.SetAppRole(context.Background(), u.User.ID, tc.role, Actor{}); err != nil {
					t.Fatal(err)
				}
			}
			status, got := f.myPermissions(t, u.Token)
			if status != http.StatusOK {
				t.Fatalf("status %d, want 200", status)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("permissions (-want +got):\n%s", diff)
			}
		})
	}
}

func TestMyPermissionsFollowRoleChanges(t *testing.T) {
	t.Parallel()
	f := setupAccessWith(t, Config{AllowUnverifiedLogin: true, OrgRoles: testOrgRoles, AppRoles: permissionRoles})
	u := f.signUp(t, testEmail)
	ctx := context.Background()

	if err := f.auth.SetAppRole(ctx, u.User.ID, "support", Actor{}); err != nil {
		t.Fatal(err)
	}
	if _, got := f.myPermissions(t, u.Token); len(got) != 2 {
		t.Fatalf("as support: %v", got)
	}
	// The same session sees a demotion, and losing the role, at once.
	if err := f.auth.SetAppRole(ctx, u.User.ID, "auditor", Actor{}); err != nil {
		t.Fatal(err)
	}
	if _, got := f.myPermissions(t, u.Token); !cmp.Equal(got, []string{"users:read"}) {
		t.Errorf("after demotion: %v, want [users:read]", got)
	}
	if err := f.auth.SetAppRole(ctx, u.User.ID, "", Actor{}); err != nil {
		t.Fatal(err)
	}
	if _, got := f.myPermissions(t, u.Token); !cmp.Equal(got, []string{}) {
		t.Errorf("after losing the role: %v, want none", got)
	}

	// A role stored in the database but no longer in AppRoles grants
	// nothing, as it does in Require.
	if _, err := f.pool.Exec(ctx, `UPDATE auth.user_roles SET role = 'retired' WHERE user_id = $1`, u.User.ID); err != nil {
		t.Fatal(err)
	}
	if _, got := f.myPermissions(t, u.Token); !cmp.Equal(got, []string{}) {
		t.Errorf("with an undefined role: %v, want none", got)
	}
}

func TestMyPermissionsRefusals(t *testing.T) {
	t.Parallel()
	f := setupKeys(t)
	u := f.userWithRole(t, testEmail, "support")
	_, key := f.newKey(t, u.User.ID, "users:read")

	for name, tok := range map[string]string{
		"logged out":      "",
		"unknown session": "not-a-session",
		// Only Require takes a key. A key's holder can't learn what its
		// owner may do.
		"an API key": key,
	} {
		if status, _ := f.myPermissions(t, tok); status != http.StatusUnauthorized {
			t.Errorf("%s: status %d, want 401", name, status)
		}
	}

	// A user who must set up 2FA is sent to do that first, as everywhere
	// Authenticated guards.
	g := setupAccessWith(t, Config{AllowUnverifiedLogin: true, OrgRoles: testOrgRoles, AppRoles: permissionRoles, TwoFactorRoles: []string{"admin"}})
	admin := g.signUp(t, testEmail)
	if err := g.auth.SetAppRole(context.Background(), admin.User.ID, "admin", Actor{}); err != nil {
		t.Fatal(err)
	}
	res := g.do(t, http.MethodGet, "/v1/users/me/permissions", "", withToken(admin.Token))
	if res.status != http.StatusForbidden {
		t.Errorf("2FA not set up: status %d, want 403; body %s", res.status, res.body)
	}
}
