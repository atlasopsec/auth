import { expect, test } from "@playwright/test";

import { PASSWORD, field, newEmail, newIP, verifiedUser } from "./helpers";

test.use({ extraHTTPHeaders: { "x-real-ip": newIP() } });

// The example API lets keys carry "reports:read", but a new user has no app
// role, so they can't give a key anything: the page lists their keys and
// says so, with no form. The form, and a key being made, are covered by
// the unit tests.
test("the API keys page lists keys and offers no form to a role without key permissions", async ({
  page,
  request,
}) => {
  const email = newEmail();
  await verifiedUser(request, email);
  await page.goto("/login");
  await field(page, "Email").fill(email);
  await field(page, "Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Log in" }).click();
  await expect(page).not.toHaveURL(/\/login$/);

  await page.goto("/account");
  await page.getByRole("link", { name: "API keys" }).click();
  await expect(page).toHaveURL("/account/api-keys");
  await expect(page.getByText("You have no keys.")).toBeVisible();

  await expect(page.getByText("Your role can't make API keys.")).toBeVisible();
  await expect(
    page.getByRole("checkbox", { name: "Read reports" }),
  ).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Create key" })).toHaveCount(0);
});

test("a logged-out visitor is sent to log in", async ({ page }) => {
  await page.goto("/account/api-keys");
  await expect(page).toHaveURL(/\/login\?next=%2Faccount%2Fapi-keys$/);
});
