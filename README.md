# auth

Shared Go authentication module: sessions, passwords, OAuth, 2FA, and RBAC.

> **Status: `v1`.** The exported Go API and the HTTP endpoints follow semantic versioning: nothing is removed or changed until `v2`. What changed in each release is in [CHANGELOG.md](CHANGELOG.md).

```go
import "github.com/atlasopsec/auth"
```

## What it does

Built for Go APIs that own their own Postgres database, with Next.js web apps and React Native mobile apps as clients.

- **Passwords:** argon2id hashing, breached-password checks, reset and email verification flows
- **Sessions:** random opaque tokens (only hashes stored), cookie and bearer-token support, expiry, "log out everywhere"
- **Sign in with Google, GitHub, and Apple:** OAuth with PKCE, safe account linking
- **Two-factor authentication:** TOTP with recovery codes
- **Roles and permissions (RBAC):** `resource:action` permissions, organizations, deny by default
- **Abuse protection:** rate limiting, no account enumeration, security event log

The design follows the auth standard in [`jakefrenzel/engineering-standards`](https://github.com/jakefrenzel/engineering-standards).

## Encryption key

Every project needs an `AUTH_ENCRYPTION_KEY`: 32 random bytes, base64-encoded, passed as `Config.EncryptionKey`. It encrypts users' 2FA secrets, and the PKCE verifiers of sign-ins in progress.

```sh
openssl rand -base64 32
```

Keep it in Railway's variables with the other secrets, and **back it up**. If it's lost, every user who has 2FA on has to set it up again. Until then they can't log in; turn their 2FA off with `ResetTwoFactor`.

## Sign in with Google, GitHub, and Apple

Turn on a provider with its client ID and secret, keeping the secret in a Railway variable:

```go
OAuth: auth.OAuth{
	Google: &auth.Google{ClientID: "…", ClientSecret: os.Getenv("GOOGLE_CLIENT_SECRET")},
	GitHub: &auth.GitHub{ClientID: "…", ClientSecret: os.Getenv("GITHUB_CLIENT_SECRET")},
	Apple:  &auth.Apple{BundleIDs: []string{"com.example.app"}},
},
```

At each provider, register these redirect URIs, both served by the web app:
- `{AppURL}/oauth/callback`
- `{AppURL}/oauth/callback/mobile`, which hands the result to the mobile app's deep link

Use a Google OAuth client of type "Web application". For GitHub, register `{AppURL}/oauth/callback` as the callback URL; GitHub accepts paths under it.

Apple is native Sign in with Apple in the iOS app only, which Apple requires when an iOS app offers Google or GitHub. It needs only the app's bundle ID: the app sends Apple's signed token to `POST /v1/apple-sign-ins`.

## Restricting sign-ups

To let only some people sign up, for example the addresses on an allowlist, return `auth.ErrSignUpNotAllowed` from `Hooks.OnUserCreated`:

```go
OnUserCreated: func(ctx context.Context, tx pgx.Tx, u auth.User) error {
	if !invited(ctx, tx, u.Email) {
		return auth.ErrSignUpNotAllowed
	}
	return nil
},
```

The sign-up is rolled back and logged at Info. In verify first mode (the default), the response is the same `202` an accepted sign-up gets, and no email is sent, so nobody can use the endpoint to learn which addresses are allowed. With `AllowUnverifiedLogin`, and for sign-ups with a provider, the answer is `403 sign_up_not_allowed`. Any other error from the hook is logged as an error. With `AllowUnverifiedLogin`, and for sign-ups with a provider, it's answered with a `500`. In verify first mode the `202` has already been sent: an email and password sign-up answers before creating the user, so its timing doesn't reveal whether the address has an account, and the hook runs just after.

## Users locked out of 2FA

A user who has lost both their authenticator and their recovery codes can't get back in by themselves. After confirming who they are some other way, support turns their 2FA off from admin tooling:

```go
// Also ends their sessions and emails them. ActorOf records the support
// agent in the security event log.
err := a.ResetTwoFactor(ctx, userID, a.ActorOf(r))
```

There's no endpoint for it, on purpose.

## Moving accounts in from another system

A project moving onto the module copies its accounts in one way, through Go calls, never by writing to the `auth` schema: `CreateUser` and `UpdateUser` take existing password hashes (argon2id, or bcrypt with `Config.AllowBcryptHashes`), `SetMemberRole` sets memberships, and `ImportTwoFactor` brings 2FA along. While the other system still owns the accounts, `Config.AccountsManagedElsewhere` turns off the endpoints that would change them. See [docs/api.md §12–16](docs/api.md).

## Rate limits and cleanup

The module rate-limits logins, sign-ups, emails, and sign-in starts per client IP, and emails per address, in Postgres, so every API instance shares the counts. Repeated wrong passwords slow down further attempts, growing to 15 minutes, but never lock an account. Limited requests get `429 rate_limited` with `Retry-After`. The limits are in [docs/api.md §10](docs/api.md).

A background job deletes expired sessions, links, and other short-lived rows every hour. To run it on your own schedule instead, set `Config.DisableCleanup` and call `a.Cleanup(ctx)`.

## Security event log

Logins, failed logins, logouts, and every password, 2FA, OAuth, email, and role change are recorded in `auth.auth_events`, with the IP and user agent but never secrets or email addresses. They're kept for a year. Read a user's events with `a.Events(ctx, userID, cursor)` in admin tooling, or pass each one on, for example to Sentry or PostHog, with `Hooks.OnEvent`. The full list is in [docs/api.md §10](docs/api.md).

Users are emailed when they log in from a browser or app and network (IPv4 `/24` or IPv6 `/48`) that hasn't logged in to their account in the last 90 days. Override the email with `Emails.NewDeviceLogin`, or turn it off with `Config.DisableNewDeviceEmails`.

## API keys

For machines that call the project's API, such as a tool pulling a list every hour. Set `Config.APIKeyPermissions` to the permissions a key may carry, and `Config.APIKeyPrefix` to a short name that starts every key. Users make keys with `POST /v1/api-keys`, giving their password and 2FA code. A key acts as the user who made it, only under `Require`, and only with what it lists and their role still has. Every key expires within a year, and its owner is emailed when it's made and 14 days before it expires. Only a hash is stored. See [docs/api.md §18](docs/api.md).

## What a user may do

`GET /v1/users/me/permissions` lists the permissions the logged-in user's app role has, so a web app can leave out what they can't use. It's never the check: every route still asks `Require`. See [docs/api.md §19](docs/api.md).

A project that shows who did something, such as the author of a record its own table points at with `auth.users(id)`, looks the users up from code with `Users`, a page at a time, never by reading the `auth` schema. There's no endpoint for it: who may see another user's email is the project's decision. See [docs/api.md §20](docs/api.md).

A project's own admin page lists every user, with their app role and whether 2FA is on, with `ListUsers`, a page at a time. A project that keeps its own invitations gives an invited person their starting role with `Hooks.AppRoleFor`, in the transaction that creates them. See [docs/api.md §21](docs/api.md).

## Next.js template

[`templates/nextjs`](templates/nextjs/README.md) is the web half: the session cookie, `proxy.ts`, a session helper, the login, 2FA, and sign-up pages, and the pages the module's emails link to. Projects copy its auth parts into their own Next.js app.

## Example

[`examples/api`](examples/api/main.go) is a small Go API built on the module, showing how to wire `auth.New`. It serves the Next.js template in development and tests. It prints emails instead of sending them, so never deploy it.

## Design

How the module is structured and how projects use it: [docs/design.md](docs/design.md). The public Go API and HTTP endpoints: [docs/api.md](docs/api.md).

## Roadmap

- [x] Password hashing and secure token generation
- [x] Database schema, embedded migrations, and sessions
- [x] HTTP middleware, sign-up, login, and session endpoints
- [x] Email verification and password reset
- [x] Email change
- [x] Roles, permissions, and organizations
- [x] Two-factor authentication (TOTP)
- [x] OAuth: Google, GitHub, Apple
- [x] Rate limiting, security event log, and email sending
- [x] Next.js template
- [x] `v1.0.0`

## Security

Found a vulnerability? Please report it privately. See [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
