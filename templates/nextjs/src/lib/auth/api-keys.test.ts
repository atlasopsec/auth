import { describe, expect, it } from "vitest";

import { offeredApiKeyPermissions } from "@/lib/auth/api-keys";

const all = [
  { value: "reports:read", label: "Read reports" },
  { value: "exports:read", label: "Take exports" },
];

describe("offeredApiKeyPermissions", () => {
  it("offers only what the user's role has, in the page's order", () => {
    expect(
      offeredApiKeyPermissions(
        new Set(["users:ban", "exports:read", "reports:read"]),
        all,
      ),
    ).toEqual(all);
    expect(
      offeredApiKeyPermissions(new Set(["exports:read", "users:ban"]), all),
    ).toEqual([{ value: "exports:read", label: "Take exports" }]);
  });

  it("offers nothing to a role without any key permission", () => {
    expect(offeredApiKeyPermissions(new Set(["users:read"]), all)).toEqual([]);
    expect(offeredApiKeyPermissions(new Set(), all)).toEqual([]);
  });
});
