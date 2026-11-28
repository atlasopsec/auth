package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/atlasopsec/auth/internal/db"
	"github.com/atlasopsec/auth/internal/emailtoken"
	"github.com/atlasopsec/auth/internal/httpapi"
	"github.com/atlasopsec/auth/internal/password"
	"github.com/atlasopsec/auth/internal/session"
)

// maxEmailLength matches the limit on auth.users.email.
const maxEmailLength = 254

// Register adds the module's endpoints to mux. Defining a route the module
// already owns makes mux panic at startup, which surfaces the clash
// immediately.
//
// With Config.AccountsManagedElsewhere, the endpoints that create or
// change accounts aren't added.
func (a *Auth) Register(mux *http.ServeMux) {
	mux.Handle("POST /v1/sessions", endpoint(a.limitIP(limitLogin, http.HandlerFunc(a.logIn))))
	if !a.managedElsewhere {
		mux.Handle("POST /v1/users", endpoint(a.limitIP(limitSignUp, http.HandlerFunc(a.signUp))))
		mux.Handle("POST /v1/email-verifications", endpoint(a.limitIP(limitEmailIP, http.HandlerFunc(a.requestVerification))))
		mux.Handle("POST /v1/email-verifications/confirm", endpoint(a.limitIP(limitLogin, http.HandlerFunc(a.confirmVerification))))
		mux.Handle("POST /v1/password-resets", endpoint(a.limitIP(limitEmailIP, http.HandlerFunc(a.requestPasswordReset))))
		mux.Handle("POST /v1/password-resets/confirm", endpoint(a.limitIP(limitLogin, http.HandlerFunc(a.confirmPasswordReset))))
		mux.Handle("POST /v1/users/me/password", endpoint(a.Authenticated(a.limitIP(limitLogin, http.HandlerFunc(a.changePassword)))))
		mux.Handle("POST /v1/email-changes", endpoint(a.Authenticated(a.limitIP(limitEmailIP, http.HandlerFunc(a.requestEmailChange)))))
		mux.Handle("POST /v1/email-changes/confirm", endpoint(http.HandlerFunc(a.confirmEmailChange)))
	}
	a.registerOrganizations(mux)
	a.registerTwoFactor(mux)
	a.registerOAuth(mux)
	mux.Handle("GET /v1/users/me", endpoint(a.duringSetup(http.HandlerFunc(a.me))))
	mux.Handle("GET /v1/users/me/permissions", endpoint(a.Authenticated(http.HandlerFunc(a.myPermissions))))
	mux.Handle("GET /v1/sessions", endpoint(a.Authenticated(http.HandlerFunc(a.listSessions))))
	mux.Handle("DELETE /v1/sessions/current", endpoint(a.duringSetup(http.HandlerFunc(a.logOut))))
	mux.Handle("DELETE /v1/sessions/{id}", endpoint(a.Authenticated(http.HandlerFunc(a.endSession))))
	mux.Handle("DELETE /v1/sessions", endpoint(a.Authenticated(http.HandlerFunc(a.logOutEverywhere))))
	a.registerAPIKeys(mux)
}

// endpoint adds what every module endpoint needs. Responses carry tokens
// and account details, so nothing may cache them.
func endpoint(h http.Handler) http.Handler {
	return guarded{httpapi.WithRequestID(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		h.ServeHTTP(w, r)
	}))}
}

type credentialsRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	Client   string `json:"client"`
}

// loginRequest is a login with the password.
type loginRequest struct {
	credentialsRequest
	// DeviceToken is the device token from this browser or app's last
	// login with the password, if it has one.
	DeviceToken string `json:"device_token"`
}

type loginResponse struct {
	User      userJSON  `json:"user"`
	Token     string    `json:"token"`
	ExpiresAt timestamp `json:"expires_at"`
	// AbsoluteExpiresAt is the latest the session can last, however often
	// it's used. The web app sets its cookie to last until then.
	AbsoluteExpiresAt timestamp `json:"absolute_expires_at"`
	// DeviceToken is set by a login with the password: the client keeps it
	// and sends it with its next one (device_tokens.go). It's null for
	// other ways to log in.
	DeviceToken *string `json:"device_token"`
}

func newLoginResponse(u userJSON, tok string, s session.Session) loginResponse {
	return loginResponse{User: u, Token: tok, ExpiresAt: timestamp(s.ExpiresAt), AbsoluteExpiresAt: timestamp(s.AbsoluteExpiresAt)}
}

func (a *Auth) signUp(w http.ResponseWriter, r *http.Request) {
	var req credentialsRequest
	if err := httpapi.Decode(w, r, &req); err != nil {
		httpapi.WriteDecodeError(w, r, err)
		return
	}
	req.Email = strings.TrimSpace(req.Email)

	var details []httpapi.FieldError
	if fe, ok := checkEmail(req.Email); !ok {
		details = append(details, fe)
	}
	if fe, ok := checkNewPassword(req.Password); !ok {
		details = append(details, fe)
	}
	if fe, ok := checkClient(req.Client); !ok {
		details = append(details, fe)
	}
	if details != nil {
		writeValidationFailed(w, r, details)
		return
	}
	// Sign-up emails the address: a verification link, or a notice if it
	// has an account.
	if !a.allowEmailTo(w, r, req.Email) {
		return
	}
	if fe, ok := a.checkBreached(r, "password", req.Password); !ok {
		writeValidationFailed(w, r, []httpapi.FieldError{fe})
		return
	}

	hash, err := password.Hash(req.Password, password.DefaultParams)
	if err != nil {
		httpapi.WriteInternalError(w, r, a.log, err)
		return
	}
	if !a.allowUnverified {
		// Verify first: the answer is the same 202 whatever the address,
		// so everything that depends on it, starting with whether it has
		// an account, happens after answering. Both cases then take the
		// same time (standards/auth.md §9).
		email := req.Email
		a.afterResponse(r, func(ctx context.Context) error {
			return a.finishSignUp(ctx, email, hash)
		})
		writeVerificationRequired(w, r)
		return
	}

	ip, ua := httpapi.Client(r, a.trusted)
	created, err := a.createUser(r.Context(), req.Email, hash, session.Meta{Client: session.Client(req.Client), IP: ip, UserAgent: ua})
	if errors.Is(err, errEmailTaken) {
		httpapi.WriteError(w, r, http.StatusConflict, "email_taken", "An account with this email already exists.", nil)
		return
	}
	if errors.Is(err, ErrSignUpNotAllowed) {
		a.logSignUpNotAllowed(r.Context())
		writeSignUpNotAllowed(w, r)
		return
	}
	if err != nil {
		httpapi.WriteInternalError(w, r, a.log, err)
		return
	}
	a.logEvent(r, "auth: user signed up", created.user.ID)
	a.sendEmail(created.user.Email, a.emails.VerifyEmail, emailtoken.VerifyEmail, created.verifyToken, created.verifyTokenID)
	httpapi.WriteJSON(w, r, http.StatusCreated, newLoginResponse(toUserJSON(created.user), created.sessionToken, created.session))
}

// finishSignUp does a verify first sign-up after the response: it creates
// the user and emails them a verification link, or, if the address has an
// account, tells its owner instead. A sign-up refused by OnUserCreated is
// logged at Info and sends nothing.
func (a *Auth) finishSignUp(ctx context.Context, email, hash string) error {
	created, err := a.createUser(ctx, email, hash, session.Meta{})
	switch {
	case errors.Is(err, errEmailTaken):
		return a.notifyExistingAccount(ctx, email)
	case errors.Is(err, ErrSignUpNotAllowed):
		a.logSignUpNotAllowed(ctx)
		return nil
	case err != nil:
		return err
	}
	a.logUserEvent(ctx, "auth: user signed up", created.user.ID)
	a.sendEmail(created.user.Email, a.emails.VerifyEmail, emailtoken.VerifyEmail, created.verifyToken, created.verifyTokenID)
	return nil
}

func writeVerificationRequired(w http.ResponseWriter, r *http.Request) {
	httpapi.WriteJSON(w, r, http.StatusAccepted, map[string]bool{"verification_required": true})
}

func writeSignUpNotAllowed(w http.ResponseWriter, r *http.Request) {
	httpapi.WriteError(w, r, http.StatusForbidden, "sign_up_not_allowed", "Sign-ups aren't open to this email address.", nil)
}

// logSignUpNotAllowed logs a sign-up refused by Hooks.OnUserCreated. It's
// an expected outcome, so it's Info, and it has no user ID or email: the
// user was rolled back, and the address is personal data.
func (a *Auth) logSignUpNotAllowed(ctx context.Context) {
	a.log.InfoContext(ctx, "auth: sign-up not allowed",
		slog.String("request_id", httpapi.RequestIDFrom(ctx)))
}

// notifyExistingAccount handles a verify first sign-up with an email that
// already has an account. Nothing about the account changes, so a sign-up
// can't overwrite someone's password. The owner gets a new verification
// link if they never verified, or otherwise a notice with a password reset
// link. Within the cooldown nothing is sent, which the response doesn't
// reveal.
func (a *Auth) notifyExistingAccount(ctx context.Context, email string) error {
	row, err := a.q.GetUserByEmail(ctx, email)
	if errors.Is(err, pgx.ErrNoRows) {
		// Deleted since the sign-up failed; nothing to tell anyone.
		return nil
	}
	if err != nil {
		return fmt.Errorf("looking up existing account: %w", err)
	}

	kind, tmpl := emailtoken.ResetPassword, a.emails.SignUpAttempt
	if row.EmailVerifiedAt == nil {
		kind, tmpl = emailtoken.VerifyEmail, a.emails.VerifyEmail
	}
	tok, t, err := a.tokens.Create(ctx, row.ID, kind, "")
	if errors.Is(err, emailtoken.ErrCooldown) {
		return nil
	}
	if err != nil {
		return err
	}
	a.sendEmail(row.Email, tmpl, kind, tok, t.ID)
	return nil
}

var errEmailTaken = errors.New("email taken")

type createdUser struct {
	user          User
	verifyToken   string
	verifyTokenID uuid.UUID
	// sessionToken and session are set only with AllowUnverifiedLogin.
	sessionToken string
	session      session.Session
}

// createUser creates the user, runs OnUserCreated, creates their email
// verification token and, with AllowUnverifiedLogin, their first session
// with meta, all in one transaction.
func (a *Auth) createUser(ctx context.Context, email, hash string, meta session.Meta) (createdUser, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return createdUser{}, fmt.Errorf("generating user ID: %w", err)
	}

	tx, err := a.pool.Begin(ctx)
	if err != nil {
		return createdUser{}, fmt.Errorf("beginning sign-up: %w", err)
	}
	// After Commit this is a no-op.
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()

	row, err := db.New(tx).CreateUser(ctx, db.CreateUserParams{
		ID:           id,
		Email:        email,
		PasswordHash: &hash,
		Now:          a.now().UTC().Truncate(time.Microsecond),
	})
	if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "23505" && pgErr.ConstraintName == "idx_users_email" {
		return createdUser{}, errEmailTaken
	}
	if err != nil {
		return createdUser{}, fmt.Errorf("creating user: %w", err)
	}
	c := createdUser{user: userFromRow(row)}

	if a.hooks.OnUserCreated != nil {
		if err := a.hooks.OnUserCreated(ctx, tx, c.user); err != nil {
			return createdUser{}, fmt.Errorf("OnUserCreated hook: %w", err)
		}
	}

	tok, t, err := emailtoken.NewManager(tx, a.now).Create(ctx, c.user.ID, emailtoken.VerifyEmail, "")
	if err != nil {
		return createdUser{}, err
	}
	c.verifyToken, c.verifyTokenID = tok, t.ID

	if a.allowUnverified {
		c.sessionToken, c.session, err = session.NewManager(tx, a.now).Create(ctx, c.user.ID, meta, session.Standard)
		if err != nil {
			return createdUser{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return createdUser{}, fmt.Errorf("committing sign-up: %w", err)
	}
	return c, nil
}

func (a *Auth) logIn(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := httpapi.Decode(w, r, &req); err != nil {
		httpapi.WriteDecodeError(w, r, err)
		return
	}
	req.Email = strings.TrimSpace(req.Email)

	var details []httpapi.FieldError
	if req.Email == "" {
		details = append(details, httpapi.FieldError{Field: "email", Code: "required", Message: "Enter your email address."})
	}
	if req.Password == "" {
		details = append(details, httpapi.FieldError{Field: "password", Code: "required", Message: "Enter your password."})
	}
	if fe, ok := checkClient(req.Client); !ok {
		details = append(details, fe)
	}
	if details != nil {
		writeValidationFailed(w, r, details)
		return
	}
	// After repeated failures, an attempt that comes too early is refused
	// without checking the password, so waiting can't be skipped by
	// guessing faster. An attempt that may go ahead is counted as a failure
	// now, before the slow password check, so attempts sent at once can't
	// all get through; a right password takes it back.
	from := a.clientIP(r)
	dev := a.parseDevice(req.DeviceToken, req.Email)
	device := dev.key
	wait, claim, err := a.claimLoginAttempt(r.Context(), req.Email, from, device)
	if err != nil {
		httpapi.WriteInternalError(w, r, a.log, err)
		return
	}
	if wait > 0 {
		writeRateLimited(w, r, wait)
		return
	}

	row, err := a.q.GetUserByEmail(r.Context(), req.Email)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && row.PasswordHash == nil {
		// Unknown email, or an account that only signs in with OAuth. Do a
		// password check's worth of work so the response takes as long as
		// a wrong password would, and count it the same.
		_, _ = a.verifyPassword(r.Context(), uuid.Nil, req.Password, nil)
		a.wrongPassword(w, r, nil)
		return
	}
	if err != nil {
		httpapi.WriteInternalError(w, r, a.log, err)
		return
	}
	ok, err := a.verifyPassword(r.Context(), row.ID, req.Password, row.PasswordHash)
	if err != nil {
		httpapi.WriteInternalError(w, r, a.log, fmt.Errorf("verifying password for user %s: %w", row.ID, err))
		return
	}
	if !ok {
		a.wrongPassword(w, r, &row.ID)
		return
	}
	if err := a.loginSucceeded(r.Context(), claim); err != nil {
		httpapi.WriteInternalError(w, r, a.log, err)
		return
	}
	a.rehashIfNeeded(r, row, req.Password)
	if row.EmailVerifiedAt == nil && !a.allowUnverified {
		// Only reached with the correct password, so this reveals nothing
		// to someone who doesn't already know it.
		httpapi.WriteError(w, r, http.StatusForbidden, "email_not_verified", "Verify your email address to log in. Check your inbox for the link.", nil)
		return
	}

	_, tf, err := a.userWithTwoFactor(r.Context(), a.q, row.ID)
	if err != nil {
		httpapi.WriteInternalError(w, r, a.log, err)
		return
	}
	// The same device keeps its ID, and that a 2FA code was entered on it.
	deviceToken := a.newDeviceToken(req.Email, dev, dev.twoFactor)
	if tf.enabled {
		a.writeChallenge(w, r, row.ID, session.Client(req.Client), &deviceToken, dev.twoFactorScope())
		return
	}

	ip, ua := httpapi.Client(r, a.trusted)
	tok, s, err := a.sessions.Create(r.Context(), row.ID, session.Meta{Client: session.Client(req.Client), IP: ip, UserAgent: ua}, sessionPolicy(tf))
	if err != nil {
		httpapi.WriteInternalError(w, r, a.log, err)
		return
	}
	a.logEvent(r, "auth: user logged in", row.ID)
	a.event(r, EventLoginSucceeded, &row.ID, nil, map[string]string{"method": "password"})
	res := newLoginResponse(toUserJSON(userFromRow(row)), tok, s)
	res.DeviceToken = &deviceToken
	httpapi.WriteJSON(w, r, http.StatusCreated, res)
}

// wrongPassword answers a failed login, which claimLoginAttempt already
// counted. userID is nil for an email without a password.
func (a *Auth) wrongPassword(w http.ResponseWriter, r *http.Request, userID *uuid.UUID) {
	a.event(r, EventLoginFailed, userID, nil, map[string]string{"method": "password"})
	writeInvalidCredentials(w, r)
}

// rehashIfNeeded upgrades a bcrypt hash, or an argon2id hash made with
// other cost settings, now that the password is known. Failing only means it's tried again on
// the next login, so it doesn't fail the login.
func (a *Auth) rehashIfNeeded(r *http.Request, row db.AuthUser, pw string) {
	if !needsRehash(*row.PasswordHash) {
		return
	}
	hash, err := password.Hash(pw, password.DefaultParams)
	if err == nil {
		_, err = a.q.RehashPassword(r.Context(), db.RehashPasswordParams{
			ID:      row.ID,
			OldHash: row.PasswordHash,
			NewHash: &hash,
			Now:     a.now().UTC().Truncate(time.Microsecond),
		})
	}
	if err != nil {
		a.log.WarnContext(r.Context(), "auth: rehashing password",
			slog.String("request_id", httpapi.RequestIDFrom(r.Context())),
			slog.String("user_id", row.ID.String()),
			slog.String("error", err.Error()))
	}
}

// meJSON is the logged-in user, with their 2FA status.
type meJSON struct {
	userJSON
	TwoFactorEnabled  bool `json:"two_factor_enabled"`
	TwoFactorRequired bool `json:"two_factor_required"`
}

func (a *Auth) me(w http.ResponseWriter, r *http.Request) {
	c, _ := currentFrom(r.Context())
	status, err := a.twoFactorStatus(r.Context(), c.user.ID)
	if err != nil {
		httpapi.WriteInternalError(w, r, a.log, err)
		return
	}
	httpapi.WriteJSON(w, r, http.StatusOK, meJSON{userJSON: toUserJSON(c.user), TwoFactorEnabled: status.enabled, TwoFactorRequired: status.required})
}

type sessionJSON struct {
	ID         uuid.UUID `json:"id"`
	Client     string    `json:"client"`
	IP         *string   `json:"ip"`
	UserAgent  *string   `json:"user_agent"`
	LastUsedAt timestamp `json:"last_used_at"`
	ExpiresAt  timestamp `json:"expires_at"`
	CreatedAt  timestamp `json:"created_at"`
	IsCurrent  bool      `json:"is_current"`
}

type sessionList struct {
	Data       []sessionJSON `json:"data"`
	NextCursor *string       `json:"next_cursor"`
}

func (a *Auth) listSessions(w http.ResponseWriter, r *http.Request) {
	c, _ := currentFrom(r.Context())
	sessions, err := a.sessions.List(r.Context(), c.user.ID)
	if err != nil {
		httpapi.WriteInternalError(w, r, a.log, err)
		return
	}
	list := sessionList{Data: make([]sessionJSON, len(sessions))}
	for i, s := range sessions {
		j := sessionJSON{
			ID:         s.ID,
			Client:     string(s.Client),
			LastUsedAt: timestamp(s.LastUsedAt),
			ExpiresAt:  timestamp(s.ExpiresAt),
			CreatedAt:  timestamp(s.CreatedAt),
			IsCurrent:  s.ID == c.session.ID,
		}
		if s.IP != nil {
			ip := s.IP.String()
			j.IP = &ip
		}
		if s.UserAgent != "" {
			j.UserAgent = &s.UserAgent
		}
		list.Data[i] = j
	}
	httpapi.WriteJSON(w, r, http.StatusOK, list)
}

func (a *Auth) logOut(w http.ResponseWriter, r *http.Request) {
	c, _ := currentFrom(r.Context())
	// ErrNotFound means a concurrent request already ended it, which is the
	// outcome the caller wants.
	if err := a.sessions.Revoke(r.Context(), c.user.ID, c.session.ID); err != nil && !errors.Is(err, session.ErrNotFound) {
		httpapi.WriteInternalError(w, r, a.log, err)
		return
	}
	a.logEvent(r, "auth: user logged out", c.user.ID)
	a.event(r, EventLogout, &c.user.ID, nil, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (a *Auth) endSession(w http.ResponseWriter, r *http.Request) {
	c, _ := currentFrom(r.Context())
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeNotFound(w, r)
		return
	}
	err = a.sessions.Revoke(r.Context(), c.user.ID, id)
	if errors.Is(err, session.ErrNotFound) {
		writeNotFound(w, r)
		return
	}
	if err != nil {
		httpapi.WriteInternalError(w, r, a.log, err)
		return
	}
	a.logEvent(r, "auth: session ended", c.user.ID)
	a.event(r, EventSessionEnded, &c.user.ID, nil, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (a *Auth) logOutEverywhere(w http.ResponseWriter, r *http.Request) {
	c, _ := currentFrom(r.Context())
	if _, err := a.sessions.RevokeAll(r.Context(), c.user.ID); err != nil {
		httpapi.WriteInternalError(w, r, a.log, err)
		return
	}
	// Someone logging out everywhere may think their account is in other
	// hands, so their API keys go too.
	keys, err := deleteUserAPIKeys(r.Context(), a.q, c.user.ID)
	if err != nil {
		httpapi.WriteInternalError(w, r, a.log, err)
		return
	}
	a.logEvent(r, "auth: user logged out everywhere", c.user.ID)
	a.event(r, EventLogoutEverywhere, &c.user.ID, nil, nil)
	for _, id := range keys {
		e := revokedKeyEvent(c.user.ID, id)
		a.event(r, e.Type, e.UserID, nil, e.Metadata)
	}
	w.WriteHeader(http.StatusNoContent)
}

// logEvent logs an auth event with only IDs: never emails, passwords, or
// tokens.
func (a *Auth) logEvent(r *http.Request, msg string, userID uuid.UUID) {
	a.logUserEvent(r.Context(), msg, userID)
}

// logUserEvent is logEvent for work done after the response, with the
// request's context.
func (a *Auth) logUserEvent(ctx context.Context, msg string, userID uuid.UUID) {
	a.log.InfoContext(ctx, msg,
		slog.String("request_id", httpapi.RequestIDFrom(ctx)),
		slog.String("user_id", userID.String()))
}

func checkEmail(email string) (httpapi.FieldError, bool) {
	fe := httpapi.FieldError{Field: "email"}
	switch {
	case email == "":
		fe.Code, fe.Message = "required", "Enter your email address."
	case len(email) > maxEmailLength:
		fe.Code, fe.Message = "too_long", "Email addresses can be at most 254 characters."
	case !validEmail(email):
		fe.Code, fe.Message = "invalid_format", "Enter a valid email address."
	default:
		return fe, true
	}
	return fe, false
}

// validEmail accepts a single plain address, like ada@example.com: no
// display name ("Ada <ada@example.com>"), no list, no quoting tricks.
func validEmail(email string) bool {
	addr, err := mail.ParseAddress(email)
	return err == nil && addr.Name == "" && addr.Address == email && strings.Contains(email[strings.LastIndex(email, "@"):], ".")
}

func checkNewPassword(pw string) (httpapi.FieldError, bool) {
	fe := httpapi.FieldError{Field: "password"}
	switch err := password.Validate(pw); {
	case err == nil:
		return fe, true
	case pw == "":
		fe.Code, fe.Message = "required", "Enter a password."
	case errors.Is(err, password.ErrTooShort):
		fe.Code, fe.Message = "too_short", fmt.Sprintf("Passwords must be at least %d characters.", password.MinLength)
	case errors.Is(err, password.ErrTooLong):
		fe.Code, fe.Message = "too_long", fmt.Sprintf("Passwords can be at most %d characters.", password.MaxLength)
	default:
		fe.Code, fe.Message = "invalid_format", "The password contains invalid characters."
	}
	return fe, false
}

func checkClient(client string) (httpapi.FieldError, bool) {
	fe := httpapi.FieldError{Field: "client"}
	switch session.Client(client) {
	case session.ClientWeb, session.ClientMobile:
		return fe, true
	case "":
		fe.Code, fe.Message = "required", `Set client to "web" or "mobile".`
	default:
		fe.Code, fe.Message = "invalid_value", `Set client to "web" or "mobile".`
	}
	return fe, false
}

func writeValidationFailed(w http.ResponseWriter, r *http.Request, details []httpapi.FieldError) {
	httpapi.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "Some fields are invalid.", details)
}

func writeInvalidCredentials(w http.ResponseWriter, r *http.Request) {
	httpapi.WriteError(w, r, http.StatusUnauthorized, "invalid_credentials", "The email or password is incorrect.", nil)
}

func writeNotFound(w http.ResponseWriter, r *http.Request) {
	httpapi.WriteError(w, r, http.StatusNotFound, "not_found", "Not found.", nil)
}

type userJSON struct {
	ID            uuid.UUID `json:"id"`
	Email         string    `json:"email"`
	EmailVerified bool      `json:"email_verified"`
	CreatedAt     timestamp `json:"created_at"`
}

func toUserJSON(u User) userJSON {
	return userJSON{ID: u.ID, Email: u.Email, EmailVerified: u.EmailVerified, CreatedAt: timestamp(u.CreatedAt)}
}

// timestamp marshals as RFC 3339 in UTC to the second, per the API design
// standard.
type timestamp time.Time

func (t timestamp) MarshalJSON() ([]byte, error) {
	return []byte(`"` + time.Time(t).UTC().Format(time.RFC3339) + `"`), nil
}
