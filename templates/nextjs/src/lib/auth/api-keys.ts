// From the auth module's Next.js template (github.com/atlasopsec/auth, templates/nextjs), version 0.7.0.

export type ApiKeyPermission = { value: string; label: string };

// API_KEY_PERMISSIONS are what the API keys page may offer: the permissions
// in the Go API's Config.APIKeyPermissions, with a label for each. Edit
// them to match. The page offers a user only the ones their role has
// (offeredApiKeyPermissions), and the Go API checks every one again.
export const API_KEY_PERMISSIONS: ApiKeyPermission[] = [
  { value: "reports:read", label: "Read reports" },
];

// offeredApiKeyPermissions are the API_KEY_PERMISSIONS that permissions,
// the user's own (getPermissions), include. A key can't carry one its
// owner's role lacks, so the page doesn't offer it.
export function offeredApiKeyPermissions(
  permissions: ReadonlySet<string>,
  all: readonly ApiKeyPermission[] = API_KEY_PERMISSIONS,
): ApiKeyPermission[] {
  return all.filter((p) => permissions.has(p.value));
}

// API_KEY_LIFETIMES are the choices for how long a new key lasts, in days.
// The Go API allows a year at most.
export const API_KEY_LIFETIMES = [30, 90, 180, 365] as const;

export const DEFAULT_API_KEY_LIFETIME = 90;
