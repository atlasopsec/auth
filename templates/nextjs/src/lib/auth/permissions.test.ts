import { HttpResponse, http } from "msw/http";
import { describe, expect, it } from "vitest";

import { SESSION_COOKIE } from "@/lib/auth/cookies";
import { can, getPermissions } from "@/lib/auth/permissions";
import { API, apiError, apiServer } from "@/test/api";
import { fakeRequest } from "@/test/next";

function permissionsAnswer(status: number) {
  apiServer.use(
    http.get(`${API}/v1/users/me/permissions`, ({ request }) => {
      if (request.headers.get("authorization") !== "Bearer good-token") {
        return HttpResponse.json(apiError("unauthenticated", "Log in."), {
          status: 401,
        });
      }
      return status === 200
        ? HttpResponse.json({
            data: [{ name: "reports:read" }, { name: "users:read" }],
            next_cursor: null,
          })
        : HttpResponse.json(apiError("internal_error", "Oops."), { status });
    }),
  );
}

describe("getPermissions", () => {
  it("returns what the Go API says the user's role has", async () => {
    permissionsAnswer(200);
    fakeRequest.cookies.set(SESSION_COOKIE, "good-token");
    const got = await getPermissions();
    expect([...got].sort()).toEqual(["reports:read", "users:read"]);
    expect(can(got, "reports:read")).toBe(true);
    expect(can(got, "reports:delete")).toBe(false);
  });

  it("returns none without a cookie, without asking the API", async () => {
    expect((await getPermissions()).size).toBe(0);
  });

  it("returns none for a session that has ended", async () => {
    permissionsAnswer(200);
    fakeRequest.cookies.set(SESSION_COOKIE, "ended-token");
    expect((await getPermissions()).size).toBe(0);
  });

  it("fails, rather than hiding everything, when the API has a problem", async () => {
    permissionsAnswer(500);
    fakeRequest.cookies.set(SESSION_COOKIE, "good-token");
    await expect(getPermissions()).rejects.toThrow();
  });
});
