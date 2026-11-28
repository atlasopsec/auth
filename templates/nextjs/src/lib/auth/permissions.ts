// From the auth module's Next.js template (github.com/atlasopsec/auth, templates/nextjs), version 0.7.0.
import "server-only";

import { cache } from "react";

import { ApiError, callApi } from "@/lib/api/client";
import { permissionListSchema } from "@/lib/api/schemas";
import { getSessionToken } from "@/lib/auth/session";

// getPermissions returns the permissions the logged-in user's app role has,
// from the Go API, cached for one request. Use it to leave out what the
// user can't use, such as a button or a choice, after requireSession. It's
// never the check: the Go API checks every call itself, so leaving
// something in only costs the user a refusal.
export const getPermissions = cache(async (): Promise<ReadonlySet<string>> => {
  const token = await getSessionToken();
  if (!token) {
    return new Set();
  }
  try {
    const { data } = await callApi(
      "/v1/users/me/permissions",
      permissionListSchema,
      { token },
    );
    return new Set(data.map((p) => p.name));
  } catch (e) {
    // The session ended since requireSession checked it: nothing to offer.
    if (e instanceof ApiError && e.status === 401) {
      return new Set();
    }
    throw e;
  }
});

// can reports whether permissions has p.
export function can(permissions: ReadonlySet<string>, p: string): boolean {
  return permissions.has(p);
}
