// From the auth module's Next.js template (github.com/atlasopsec/auth, templates/nextjs), version 0.7.0.
import { z } from "zod";

export const userSchema = z.object({
  id: z.string(),
  email: z.string(),
  email_verified: z.boolean(),
  created_at: z.string(),
});

export type User = z.infer<typeof userSchema>;

// A device token, from a login with the password or the 2FA step after
// it. Optional, since API versions before it don't send one.
const deviceTokenSchema = z.string().nullable().optional();

// A new session, from logging in, signing up, or finishing 2FA.
export const loginSchema = z.object({
  user: userSchema,
  token: z.string(),
  expires_at: z.string(),
  absolute_expires_at: z.string(),
  device_token: deviceTokenSchema,
});

export type Login = z.infer<typeof loginSchema>;

// The answer to a login when the user has 2FA.
export const challengeSchema = z.object({
  two_factor_required: z.literal(true),
  challenge_token: z.string(),
  expires_at: z.string(),
  device_token: deviceTokenSchema,
});

export type Challenge = z.infer<typeof challengeSchema>;

export const loginOrChallengeSchema = z.union([loginSchema, challengeSchema]);

// The answer to signing up when the email must be verified first.
export const verificationRequiredSchema = z.object({
  verification_required: z.literal(true),
});

export const signUpSchema = z.union([loginSchema, verificationRequiredSchema]);

// GET /v1/users/me.
export const meSchema = userSchema.extend({
  two_factor_enabled: z.boolean(),
  two_factor_required: z.boolean(),
});

export type Me = z.infer<typeof meSchema>;

// GET /v1/users/me/permissions: the user's app permissions.
export const permissionListSchema = z.object({
  data: z.array(z.object({ name: z.string() })),
});

// GET /v1/sessions.
export const sessionListSchema = z.object({
  data: z.array(
    z.object({
      id: z.string(),
      client: z.string(),
      ip: z.string().nullable(),
      user_agent: z.string().nullable(),
      last_used_at: z.string(),
      expires_at: z.string(),
      created_at: z.string(),
      is_current: z.boolean(),
    }),
  ),
});

export type SessionInfo = z.infer<typeof sessionListSchema>["data"][number];

// POST /v1/users/me/two-factor.
export const twoFactorSetupSchema = z.object({
  secret: z.string(),
  otpauth_uri: z.string(),
});

export const recoveryCodesSchema = z.object({
  recovery_codes: z.array(z.string()),
});

// GET /v1/users/me/oauth-accounts.
export const oauthAccountsSchema = z.object({
  data: z.array(
    z.object({
      id: z.string(),
      provider: z.string(),
      email: z.string(),
      created_at: z.string(),
    }),
  ),
});

// An API key, from GET /v1/api-keys. Never the key itself.
export const apiKeySchema = z.object({
  id: z.string(),
  name: z.string(),
  hint: z.string(),
  permissions: z.array(z.string()),
  created_at: z.string(),
  expires_at: z.string(),
  last_used_at: z.string().nullable(),
  last_used_ip: z.string().nullable(),
});

export type ApiKeyInfo = z.infer<typeof apiKeySchema>;

export const apiKeyListSchema = z.object({ data: z.array(apiKeySchema) });

// POST /v1/api-keys: the key, sent this once.
export const newApiKeySchema = apiKeySchema.extend({ key: z.string() });
