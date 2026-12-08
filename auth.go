package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/atlasopsec/auth/internal/background"
	"github.com/atlasopsec/auth/internal/db"
	"github.com/atlasopsec/auth/internal/emailtoken"
	"github.com/atlasopsec/auth/internal/oauth"
	"github.com/atlasopsec/auth/internal/password"
	"github.com/atlasopsec/auth/internal/pwned"
	"github.com/atlasopsec/auth/internal/ratelimit"
	"github.com/atlasopsec/auth/internal/secretbox"
	"github.com/atlasopsec/auth/internal/sender"
	"github.com/atlasopsec/auth/internal/session"
	"github.com/atlasopsec/auth/mail"
	"github.com/atlasopsec/auth/rbac"
)

// Config configures the module. DB, Mailer, AppURL, AppName, and
// EncryptionKey are required.
type Config struct {
	// DB is the project's Postgres pool. Run Migrate on it first.
	DB *pgxpool.Pool

	// TrustedProxies are the networks allowed to set X-Forwarded-For and
	// X-Forwarded-User-Agent, normally the Next.js server on Railway's
	// private network. Requests from anywhere else use the connection's
	// own address and User-Agent.
	TrustedProxies []netip.Prefix

	Hooks Hooks

	// Logger receives the module's logs. Default: slog.Default().
	Logger *slog.Logger

	// Now returns the current time. Default: time.Now. Set it in tests to
	// control session expiry.
	Now func() time.Time

	// Mailer sends the module's emails. Required. Use mail/resend in
	// production.
	Mailer mail.Mailer

	// AppURL is the web app's base URL, for links in emails, e.g.
	// "https://app.example.com". Required. It must use https, except on
	// localhost.
	AppURL string

	// AppName appears in email subjects and text, e.g. "Acme", and as the
	// issuer in authenticator apps. Required.
	AppName string

	// EncryptionKey encrypts 2FA secrets: 32 random bytes, base64-encoded,
	// from an environment variable such as AUTH_ENCRYPTION_KEY. Generate one
	// with `openssl rand -base64 32`. Required. Keep a backup: if it's lost,
	// every user has to set up 2FA again.
	EncryptionKey string

	// AllowUnverifiedLogin lets users log in before verifying their email,
	// and makes sign-up log them in immediately. Off by default: new users
	// must verify their email, with their password, before they can log
	// in. See docs/api.md.
	AllowUnverifiedLogin bool

	// Emails overrides the default email templates.
	Emails Emails

	// DisableBreachCheck turns off checking new passwords against Have I
	// Been Pwned. The check is on by default; it sends only the first 5
	// characters of the password's SHA-1 hash, and is skipped if the API
	// doesn't answer within 2 seconds.
	DisableBreachCheck bool

	// OrgRoles are the roles a user can have in an organization, checked
	// by RequireOrg. They must include "owner", which always has every
	// permission. Leave nil if the app has no organizations.
	OrgRoles rbac.Roles

	// DisableOrganizationCreation removes POST /v1/organizations, for apps
	// that create organizations themselves with CreateOrganization.
	DisableOrganizationCreation bool

	// AppRoles are roles that apply across the whole app, such as staff
	// roles, checked by Require. Users have no app role until SetAppRole
	// gives them one. Leave nil if the app doesn't need them.
	AppRoles rbac.Roles

	// TwoFactorRoles are the privileged roles (the auth standard §6): staff
	// roles such as "support" always, and "owner" and "admin" when
	// organizations are shared by teams. Apps where each user gets their
	// own workspace may leave owner and admin out. A user with one of them,
	// in any organization, must have 2FA, and their sessions last at most
	// 12 hours. Until they set 2FA up, they can only set it up, read
	// GET /v1/users/me, and log out. Each name must be defined in OrgRoles
	// or AppRoles.
	TwoFactorRoles []string

	// OAuth turns on signing in with Google and GitHub.
	OAuth OAuth

	// DisableCleanup stops the module deleting expired data every hour in
	// the background. Call Auth.Cleanup on your own schedule instead.
	DisableCleanup bool

	// AccountsManagedElsewhere turns off the endpoints that create or
	// change accounts, for projects whose accounts are still managed in
	// another system and copied in with CreateUser, UpdateUser, and the
	// other account management methods. Off by default. With it on:
	//
	//   - Gone: sign-up, email verification, password change and reset,
	//     email change, 2FA setup and turning it off, creating
	//     organizations, invitations, changing and removing members
	//     (leaving included), and creating, changing, and deleting
	//     organization roles. Linking and unlinking providers too.
	//   - Signing in with a provider works only for provider accounts
	//     already linked; anything else is 403 sign_up_not_allowed.
	//   - Still working: logging in, 2FA at login, new recovery codes,
	//     GET /v1/users/me, sessions, logging out, reading organizations,
	//     members, and roles, renaming an organization, and every Go
	//     method.
	//
	// Users who must have 2FA (TwoFactorRoles, SetTwoFactorRequired) can't
	// set it up themselves, so give them theirs with ImportTwoFactor.
	AccountsManagedElsewhere bool

	// AllowBcryptHashes lets logins verify bcrypt password hashes ("$2a$",
	// "$2b$", or "$2y$"), such as ones moved in from another system with
	// CreateUser, and lets CreateUser and UpdateUser accept them. Off by
	// default. After a correct password the hash is replaced with an
	// argon2id one, so once every user has logged in it can be turned off
	// again. With it on, every password check, including for emails
	// without an account, also does a bcrypt check's worth of work, so the
	// time a login takes doesn't show which accounts exist or which kind of
	// hash they have.
	AllowBcryptHashes bool

	// BcryptCost is the cost of the bcrypt hashes being moved in: the
	// number after "$2b$", 4 to 15. Default: 10. Checks without a bcrypt
	// hash do work at this cost, so a login with a hash at another cost
	// takes a different time than one for an email without an account.
	// Used only with AllowBcryptHashes.
	BcryptCost int

	// DisableNewDeviceEmails stops emailing users when they log in from a
	// browser or app and network they haven't used in the last 90 days.
	DisableNewDeviceEmails bool

	// APIKeyPermissions turns on API keys, for machines that call the
	// project's API (docs/api.md §18), and lists every permission a key
	// may carry. Each must be in some role in AppRoles, and never
	// rbac.All. Only Require accepts a key. Leave it empty to keep keys
	// off.
	APIKeyPermissions []rbac.Permission

	// APIKeyPrefix starts every key, followed by "_", so a key can't be
	// mistaken for a session token and secret scanners can find one that
	// leaks, e.g. "acme". Lowercase letters, digits, and underscores,
	// starting with a letter, 3 to 20 characters. Required with
	// APIKeyPermissions.
	APIKeyPrefix string
}

// ErrSignUpNotAllowed is returned by Hooks.OnUserCreated to refuse a
// sign-up, such as one from an address that isn't on the project's
// allowlist. The sign-up is rolled back and logged at Info, not as an
// error.
//
// With email and password in verify first mode (the default), the
// response is exactly the one for an accepted sign-up, and no email is
// sent, so the endpoint doesn't reveal which addresses are allowed. With
// AllowUnverifiedLogin an accepted sign-up logs the user in, which can't
// be imitated, so a refused one gets a 403 sign_up_not_allowed. A sign-up
// with a provider (OAuth) also gets a 403 sign_up_not_allowed: the
// provider has already shown that the user owns the address.
var ErrSignUpNotAllowed = errors.New("auth: sign-up not allowed")

// Hooks let a project react to auth events.
type Hooks struct {
	// OnUserCreated runs inside the sign-up transaction. Returning an error
	// cancels the sign-up, so a project's own rows (e.g. a profile) are
	// created together with the user or not at all.
	//
	// The hook must write through tx, not the project's own pool: writes
	// through the pool aren't part of the transaction and wouldn't be
	// undone. Keep it quick, since the transaction stays open while it
	// runs.
	//
	// To refuse a sign-up, for example because the address isn't on an
	// allowlist, return ErrSignUpNotAllowed (or an error wrapping it). Any
	// other error is treated as a failure: logged as an error and, with
	// AllowUnverifiedLogin or a provider, answered with a 500.
	//
	// In verify first mode (the default), an email and password sign-up
	// answers before creating the user, so the response takes the same
	// time whether or not the address has an account. The hook then runs
	// just after the response, with the request's context values but not
	// its cancellation, and a failure can't change the 202 already sent.
	OnUserCreated func(ctx context.Context, tx pgx.Tx, u User) error

	// AppRoleFor gives a new user the app role they start with. It runs
	// wherever OnUserCreated does (sign-up, sign-up with a provider, and
	// CreateUser), just after it, in the same transaction, and returns a
	// role from Config.AppRoles, or "" for none. The role is given in that
	// transaction, so the user never exists without it, and it's recorded
	// as app_role_changed once the user is created. It's for a project that
	// decides a new user's role from its own rows, such as an invitation it
	// keeps. Read through tx, and keep it quick, as for OnUserCreated.
	//
	// Returning ErrSignUpNotAllowed refuses the sign-up, as from
	// OnUserCreated. Any other error, or a role that isn't in
	// Config.AppRoles, fails it.
	AppRoleFor func(ctx context.Context, tx pgx.Tx, u User) (string, error)

	// OnEvent runs after each security event is recorded, for projects
	// that also want auth events in their own tools, such as alerting or
	// Sentry. It runs in the request, so keep it quick and hand slow work
	// off. See the Event constants.
	OnEvent func(ctx context.Context, e Event)
}

// Auth serves the module's endpoints and protects the project's own.
// Create it with New.
type Auth struct {
	pool            *pgxpool.Pool
	q               *db.Queries
	sessions        *session.Manager
	tokens          *emailtoken.Manager
	sender          *sender.Sender
	jobs            *background.Group // work after a response, see afterResponse
	trusted         []netip.Prefix
	hooks           Hooks
	log             *slog.Logger
	now             func() time.Time
	appURL          string
	appName         string
	allowUnverified bool
	// disableNewDevice is Config.DisableNewDeviceEmails.
	disableNewDevice bool
	emails           Emails
	box              *secretbox.Box
	// breach is nil when the breach check is disabled.
	breach   breachChecker
	orgRoles rbac.Roles
	appRoles rbac.Roles
	// appPerms are the permissions AppRoles name, sorted; see
	// namedPermissions.
	appPerms       []rbac.Permission
	twoFactorRoles []string
	// privilegedPerms make a custom organization role privileged; see
	// privilegedPermissions.
	privilegedPerms []string
	// providers are the OAuth providers turned on, by name.
	providers map[string]oauth.Provider
	// apple is nil unless native Sign in with Apple is on.
	apple   *oauth.Apple
	limiter *ratelimit.Limiter
	// stopCleanup stops the background cleanup job; nil if it's off.
	stopCleanup func()
	// afterCleanup, if set, runs after each background cleanup. Tests use
	// it to wait for one.
	afterCleanup       func()
	disableOrgCreation bool
	// managedElsewhere is Config.AccountsManagedElsewhere.
	managedElsewhere bool
	// bcryptDummy is set only with Config.AllowBcryptHashes.
	bcryptDummy *password.BcryptDummy
	// keyPerms and keyPrefix are Config.APIKeyPermissions and
	// Config.APIKeyPrefix. keyPrefix is empty when keys are off.
	keyPerms  []rbac.Permission
	keyPrefix string
}

// breachChecker is implemented by *pwned.Checker, and faked in tests.
type breachChecker interface {
	Breached(ctx context.Context, password string) (bool, error)
}

// New validates cfg and returns a ready Auth. It doesn't touch the
// database; call Migrate first.
func New(cfg Config) (*Auth, error) {
	if cfg.DB == nil {
		return nil, errors.New("auth: Config.DB is required")
	}
	if cfg.Mailer == nil {
		return nil, errors.New("auth: Config.Mailer is required")
	}
	if strings.TrimSpace(cfg.AppName) == "" {
		return nil, errors.New("auth: Config.AppName is required")
	}
	appURL, err := parseAppURL(cfg.AppURL)
	if err != nil {
		return nil, err
	}
	box, err := secretbox.New(cfg.EncryptionKey)
	if err != nil {
		return nil, fmt.Errorf("auth: Config.EncryptionKey: %w", err)
	}
	for _, p := range cfg.TrustedProxies {
		if !p.IsValid() {
			return nil, fmt.Errorf("auth: invalid trusted proxy prefix %v", p)
		}
	}
	if err := cfg.OrgRoles.Validate(); err != nil {
		return nil, fmt.Errorf("auth: Config.OrgRoles: %w", err)
	}
	if cfg.OrgRoles != nil && !cfg.OrgRoles.Defines(OwnerRole) {
		return nil, errors.New(`auth: Config.OrgRoles must define an "owner" role`)
	}
	if err := cfg.AppRoles.Validate(); err != nil {
		return nil, fmt.Errorf("auth: Config.AppRoles: %w", err)
	}
	for _, role := range cfg.TwoFactorRoles {
		if !cfg.OrgRoles.Defines(role) && !cfg.AppRoles.Defines(role) {
			return nil, fmt.Errorf("auth: Config.TwoFactorRoles: %q isn't a role in Config.OrgRoles or Config.AppRoles", role)
		}
	}
	if err := checkAPIKeyConfig(cfg); err != nil {
		return nil, err
	}
	a := &Auth{
		pool:             cfg.DB,
		q:                db.New(cfg.DB),
		trusted:          append([]netip.Prefix(nil), cfg.TrustedProxies...),
		hooks:            cfg.Hooks,
		log:              cfg.Logger,
		now:              cfg.Now,
		appURL:           appURL,
		box:              box,
		appName:          cfg.AppName,
		allowUnverified:  cfg.AllowUnverifiedLogin,
		disableNewDevice: cfg.DisableNewDeviceEmails,
		emails:           cfg.Emails,
		orgRoles:         cfg.OrgRoles,
		appRoles:         cfg.AppRoles,
		appPerms:         namedPermissions(cfg.AppRoles),
		twoFactorRoles:   append([]string(nil), cfg.TwoFactorRoles...),
		privilegedPerms:  privilegedPermissions(cfg.OrgRoles, cfg.TwoFactorRoles),

		disableOrgCreation: cfg.DisableOrganizationCreation || cfg.AccountsManagedElsewhere,
		managedElsewhere:   cfg.AccountsManagedElsewhere,
		keyPerms:           slices.Clone(cfg.APIKeyPermissions),
	}
	if len(cfg.APIKeyPermissions) > 0 {
		a.keyPrefix = cfg.APIKeyPrefix
	}
	if a.log == nil {
		a.log = slog.Default()
	}
	if a.now == nil {
		a.now = time.Now
	}
	if a.emails.VerifyEmail == nil {
		a.emails.VerifyEmail = defaultVerifyEmail
	}
	if a.emails.SignUpAttempt == nil {
		a.emails.SignUpAttempt = defaultSignUpAttempt
	}
	if a.emails.PasswordReset == nil {
		a.emails.PasswordReset = defaultPasswordReset
	}
	if a.emails.PasswordChanged == nil {
		a.emails.PasswordChanged = defaultPasswordChanged
	}
	if a.emails.EmailChange == nil {
		a.emails.EmailChange = defaultEmailChange
	}
	if a.emails.EmailChanged == nil {
		a.emails.EmailChanged = defaultEmailChanged
	}
	if a.emails.Invitation == nil {
		a.emails.Invitation = defaultInvitation
	}
	if a.emails.TwoFactorEnabled == nil {
		a.emails.TwoFactorEnabled = defaultTwoFactorEnabled
	}
	if a.emails.TwoFactorDisabled == nil {
		a.emails.TwoFactorDisabled = defaultTwoFactorDisabled
	}
	if a.emails.RecoveryCodesRegenerated == nil {
		a.emails.RecoveryCodesRegenerated = defaultRecoveryCodesRegenerated
	}
	if a.emails.RecoveryCodeUsed == nil {
		a.emails.RecoveryCodeUsed = defaultRecoveryCodeUsed
	}
	if a.emails.TwoFactorGuessing == nil {
		a.emails.TwoFactorGuessing = defaultTwoFactorGuessing
	}
	if a.emails.OAuthLinked == nil {
		a.emails.OAuthLinked = defaultOAuthLinked
	}
	if a.emails.OAuthUnlinked == nil {
		a.emails.OAuthUnlinked = defaultOAuthUnlinked
	}
	if a.emails.NewDeviceLogin == nil {
		a.emails.NewDeviceLogin = defaultNewDeviceLogin
	}
	if a.emails.APIKeyCreated == nil {
		a.emails.APIKeyCreated = defaultAPIKeyCreated
	}
	if a.emails.APIKeyExpiring == nil {
		a.emails.APIKeyExpiring = defaultAPIKeyExpiring
	}
	if cfg.BcryptCost != 0 && !cfg.AllowBcryptHashes {
		return nil, errors.New("auth: Config.BcryptCost is set, but Config.AllowBcryptHashes isn't")
	}
	if cfg.AllowBcryptHashes {
		cost := cfg.BcryptCost
		if cost == 0 {
			cost = defaultBcryptCost
		}
		d, err := password.NewBcryptDummy(cost)
		if err != nil {
			return nil, fmt.Errorf("auth: Config.BcryptCost must be 4 to %d", password.MaxBcryptCost)
		}
		a.bcryptDummy = &d
	}
	if !cfg.DisableBreachCheck {
		a.breach = pwned.New(pwned.DefaultURL)
	}
	if a.providers, err = newProviders(cfg.OAuth, a.now); err != nil {
		return nil, err
	}
	if ap := cfg.OAuth.Apple; ap != nil {
		if len(ap.BundleIDs) == 0 {
			return nil, errors.New("auth: Config.OAuth.Apple needs at least one bundle ID")
		}
		a.apple = oauth.NewApple(ap.BundleIDs, oauth.DefaultAppleEndpoints(), a.now)
	}
	a.limiter = ratelimit.New(cfg.DB, a.now)
	a.sessions = session.NewManager(cfg.DB, a.now)
	a.tokens = emailtoken.NewManager(cfg.DB, a.now)
	a.sender = sender.New(cfg.Mailer, a.log)
	a.jobs = background.New(a.log)
	if !cfg.DisableCleanup {
		a.startCleanup(cleanupFirst, cleanupEvery)
	}
	if _, ok := cfg.Mailer.(*mail.Writer); ok {
		a.log.Warn("auth: emails are printed by mail.Writer, not sent. Their links contain live tokens: never use mail.Writer in production")
	}
	return a, nil
}

// Close stops the cleanup job and waits for emails that are still being
// prepared or sent, until ctx is done. Call it when the server shuts down,
// after it stops accepting requests.
func (a *Auth) Close(ctx context.Context) error {
	if a.stopCleanup != nil {
		a.stopCleanup()
	}
	// Background work sends emails, so it finishes before the sender closes.
	jobsErr := a.jobs.Close(ctx)
	if err := errors.Join(jobsErr, a.sender.Close(ctx)); err != nil {
		return fmt.Errorf("auth: closing: %w", err)
	}
	return nil
}

// User is a user account. It never contains password hashes or tokens.
type User struct {
	ID            uuid.UUID
	Email         string
	EmailVerified bool
	CreatedAt     time.Time
}

// Session is a login session. It never contains the session token.
type Session struct {
	ID uuid.UUID
	// Client is "web" or "mobile".
	Client    string
	ExpiresAt time.Time
	CreatedAt time.Time
}

func userFromRow(r db.AuthUser) User {
	return User{
		ID:            r.ID,
		Email:         r.Email,
		EmailVerified: r.EmailVerifiedAt != nil,
		CreatedAt:     r.CreatedAt.UTC(),
	}
}

func sessionFromInternal(s session.Session) Session {
	return Session{
		ID:        s.ID,
		Client:    string(s.Client),
		ExpiresAt: s.ExpiresAt,
		CreatedAt: s.CreatedAt,
	}
}
