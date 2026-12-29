// @vitest-environment jsdom
import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import TwoFactorSettingsPage from "@/app/account/two-factor/page";
import { requireSession } from "@/lib/auth/session";
import { testMe } from "@/test/fixtures";

vi.mock("@/lib/auth/session", () => ({
  TWO_FACTOR_SETUP_PATH: "/account/two-factor",
  requireSession: vi.fn(),
}));
vi.mock("@/lib/auth/account-actions", () => ({
  confirmTwoFactorSetup: vi.fn(),
  regenerateRecoveryCodes: vi.fn(),
  startTwoFactorSetup: vi.fn(),
  turnOffTwoFactor: vi.fn(),
}));
vi.mock("@/lib/auth/actions", () => ({ logOut: vi.fn() }));

const TURN_OFF = { name: "Turn off two-factor authentication" };

async function renderPage(required: boolean) {
  vi.mocked(requireSession).mockResolvedValue({
    ...testMe,
    two_factor_enabled: true,
    two_factor_required: required,
  });
  render(await TwoFactorSettingsPage());
}

describe("the two-factor page with 2FA on", () => {
  it("doesn't offer turning it off to a user who must use it", async () => {
    await renderPage(true);
    expect(screen.queryByRole("button", TURN_OFF)).toBeNull();
    expect(screen.getByText(/requires two-factor/)).toBeVisible();
    expect(
      screen.getByRole("button", { name: "Get new recovery codes" }),
    ).toBeVisible();
  });

  it("offers it to anyone else", async () => {
    await renderPage(false);
    expect(screen.getByRole("button", TURN_OFF)).toBeVisible();
    expect(screen.queryByText(/requires two-factor/)).toBeNull();
  });
});
