// @vitest-environment jsdom
import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { ChangePasswordForm } from "@/components/auth/account-forms";
import { NewPasswordField } from "@/components/auth/field";
import { ResetPasswordForm } from "@/components/auth/link-forms";
import { SignUpForm } from "@/components/auth/sign-up-form";

vi.mock("@/lib/auth/actions", () => ({ signUp: vi.fn() }));
vi.mock("@/lib/auth/account-actions", () => ({
  changePassword: vi.fn(),
  endSession: vi.fn(),
  logOutEverywhere: vi.fn(),
  requestEmailChange: vi.fn(),
}));
vi.mock("@/lib/auth/link-actions", () => ({
  confirmEmailChange: vi.fn(),
  requestPasswordReset: vi.fn(),
  resendVerification: vi.fn(),
  resetPassword: vi.fn(),
  verifyEmail: vi.fn(),
}));

describe("choosing a password", () => {
  it.each([
    ["signing up", SignUpForm, "Password", ""],
    ["changing it", ChangePasswordForm, "New password", ""],
    ["resetting it", ResetPasswordForm, "New password", "#token=made-up"],
  ])("says the rule up front when %s", async (_, Form, label, hash) => {
    window.location.hash = hash;
    render(<Form />);

    const field = await screen.findByLabelText(label);
    expect(field).toHaveAttribute("minlength", "12");
    expect(field).toHaveAccessibleDescription("At least 12 characters.");
  });

  it("holds only the new password to the rule, not the current one", () => {
    render(<ChangePasswordForm />);
    const current = screen.getByLabelText("Current password");
    expect(current).not.toHaveAttribute("minlength");
    expect(current).not.toHaveAccessibleDescription();
  });

  it("keeps the rule beside the Go API's error", () => {
    render(
      <NewPasswordField name="password" label="Password" error="Too common." />,
    );
    expect(screen.getByLabelText("Password")).toHaveAccessibleDescription(
      "At least 12 characters. Too common.",
    );
  });
});
