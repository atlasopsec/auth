// @vitest-environment jsdom
import { render, screen } from "@testing-library/react";
import { HttpResponse, http } from "msw/http";
import { describe, expect, it, vi } from "vitest";

import ApiKeysPage from "@/app/account/api-keys/page";
import { API_KEY_PERMISSIONS } from "@/lib/auth/api-keys";
import { getPermissions } from "@/lib/auth/permissions";
import { requireSession } from "@/lib/auth/session";
import { API, apiServer } from "@/test/api";
import { testMe } from "@/test/fixtures";

vi.mock("@/lib/auth/session", () => ({
  getSessionToken: async () => "session-token",
  requireSession: vi.fn(),
}));
vi.mock("@/lib/auth/permissions", () => ({ getPermissions: vi.fn() }));
vi.mock("@/lib/auth/account-actions", () => ({
  createApiKey: vi.fn(),
  revokeApiKey: vi.fn(),
}));

async function renderPage(permissions: string[]) {
  vi.mocked(requireSession).mockResolvedValue(testMe);
  vi.mocked(getPermissions).mockResolvedValue(new Set(permissions));
  apiServer.use(
    http.get(`${API}/v1/api-keys`, () =>
      HttpResponse.json({ data: [], next_cursor: null }),
    ),
  );
  render(await ApiKeysPage());
}

describe("the API keys page with no keys", () => {
  it("doesn't suggest making one to a role that can't", async () => {
    await renderPage([]);
    expect(screen.getByText("You have no keys.")).toBeVisible();
    expect(screen.queryByText(/No keys yet/)).toBeNull();
    expect(screen.getByText("Your role can't make API keys.")).toBeVisible();
  });

  it("offers the form to a role that can", async () => {
    await renderPage([API_KEY_PERMISSIONS[0].value]);
    expect(screen.getByText("No keys yet.")).toBeVisible();
    expect(screen.getByRole("button", { name: "Create key" })).toBeVisible();
  });
});
