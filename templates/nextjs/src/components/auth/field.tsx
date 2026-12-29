"use client";

// From the auth module's Next.js template (github.com/atlasopsec/auth, templates/nextjs), version 0.8.0.
import { useId, type ComponentProps } from "react";

import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";

type FieldProps = ComponentProps<"input"> & {
  name: string;
  label: string;
  hint?: string;
  error?: string;
};

// Field is a labelled input with its hint and its error, linked for screen
// readers.
export function Field({ name, label, hint, error, ...props }: FieldProps) {
  // Unique on the page, even with two fields of the same name.
  const id = useId();
  const hintId = `${id}-hint`;
  const errorId = `${id}-error`;
  const describedBy = [hint && hintId, error && errorId]
    .filter(Boolean)
    .join(" ");
  return (
    <div className="grid gap-2">
      <Label htmlFor={id}>{label}</Label>
      <Input
        id={id}
        name={name}
        aria-invalid={error ? true : undefined}
        aria-describedby={describedBy || undefined}
        {...props}
      />
      {hint && (
        <p id={hintId} className="text-sm text-neutral-500">
          {hint}
        </p>
      )}
      {error && (
        <p id={errorId} className="text-sm text-red-600">
          {error}
        </p>
      )}
    </div>
  );
}

// MIN_PASSWORD_LENGTH is the Go API's rule for a new password
// (internal/password's MinLength), which it checks again.
const MIN_PASSWORD_LENGTH = 12;

// NewPasswordField is for choosing a password, and says the rule up front.
// A field for an existing password is a plain Field: it's never held to the
// rule.
export function NewPasswordField(
  props: Pick<FieldProps, "name" | "label" | "error">,
) {
  return (
    <Field
      type="password"
      autoComplete="new-password"
      minLength={MIN_PASSWORD_LENGTH}
      hint={`At least ${MIN_PASSWORD_LENGTH} characters.`}
      required
      {...props}
    />
  );
}

// FormMessage is an error for the whole form.
export function FormMessage({ message }: { message?: string }) {
  return (
    <p role="alert" aria-live="polite" className="text-sm text-red-600">
      {message}
    </p>
  );
}
