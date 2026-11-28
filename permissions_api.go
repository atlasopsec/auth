package auth

import (
	"errors"
	"net/http"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/atlasopsec/auth/internal/httpapi"
	"github.com/atlasopsec/auth/rbac"
)

type permissionJSON struct {
	Name rbac.Permission `json:"name"`
}

type permissionList struct {
	Data       []permissionJSON `json:"data"`
	NextCursor *string          `json:"next_cursor"`
}

// myPermissions serves GET /v1/users/me/permissions (docs/api.md §19):
// which of the permissions AppRoles name the caller's app role has now, so
// a client can leave out what the user can't use. It's never the check:
// Require still decides every request, so a client that ignores this gains
// nothing.
func (a *Auth) myPermissions(w http.ResponseWriter, r *http.Request) {
	c, _ := currentFrom(r.Context())
	role, err := a.q.GetUserRole(r.Context(), c.user.ID)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		httpapi.WriteInternalError(w, r, a.log, err)
		return
	}
	if !a.appRoles.Defines(role) {
		a.warnUndefinedRole(r, role, c.user.ID)
	}
	list := permissionList{Data: []permissionJSON{}}
	for _, p := range a.appPerms {
		if a.appRoles.Has(role, p) {
			list.Data = append(list.Data, permissionJSON{Name: p})
		}
	}
	httpapi.WriteJSON(w, r, http.StatusOK, list)
}

// namedPermissions returns every permission some role lists by name,
// sorted, without rbac.All. They're all the permissions that matter:
// Require panics on one no role names. So a role with rbac.All is shown
// each of them.
func namedPermissions(roles rbac.Roles) []rbac.Permission {
	var out []rbac.Permission
	for _, perms := range roles {
		for _, p := range perms {
			if p != rbac.All {
				out = append(out, p)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
