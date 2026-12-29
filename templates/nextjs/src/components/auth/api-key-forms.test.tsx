// @vitest-environment jsdom
import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { CreateApiKeyForm } from "@/components/auth/api-key-forms";

vi.mock("@/lib/auth/account-actions", () => ({
  createApiKey: vi.fn(),
  revokeApiKey: vi.fn(),
}));

describe("CreateApiKeyForm", () => {
  it("offers only the permissions it's given", () => {
    render(
      <CreateApiKeyForm
        permissions={[{ value: "exports:read", label: "Take exports" }]}
        twoFactor={false}
      />,
    );

    const boxes = screen.getAllByRole("checkbox");
    expect(boxes).toHaveLength(1);
    expect(
      screen.getByRole("checkbox", { name: "Take exports" }),
    ).toHaveAttribute("value", "exports:read");
    expect(screen.getByRole("button", { name: "Create key" })).toBeVisible();
  });

  it("starts the only permission ticked", () => {
    render(
      <CreateApiKeyForm
        permissions={[{ value: "exports:read", label: "Take exports" }]}
        twoFactor={false}
      />,
    );
    expect(screen.getByRole("checkbox")).toBeChecked();
  });

  it("starts none ticked when there's a choice", () => {
    render(
      <CreateApiKeyForm
        permissions={[
          { value: "exports:read", label: "Take exports" },
          { value: "reports:read", label: "Read reports" },
        ]}
        twoFactor={false}
      />,
    );
    for (const box of screen.getAllByRole("checkbox")) {
      expect(box).not.toBeChecked();
    }
  });

  it("says the role can't make keys, with no form, when there are none", () => {
    render(<CreateApiKeyForm permissions={[]} twoFactor={true} />);

    expect(
      screen.getByText("Your role can't make API keys."),
    ).toBeInTheDocument();
    expect(screen.queryByRole("checkbox")).toBeNull();
    expect(screen.queryByLabelText(/password/i)).toBeNull();
    expect(screen.queryByRole("button")).toBeNull();
  });
});
