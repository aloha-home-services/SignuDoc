"use client";

import { useState } from "react";

import { FieldShell, ShellButton } from "@/components/shared/form-shell";
import {
  pickSsoRoute,
  ssoNeedsEmail,
  type SsoOption,
} from "@/lib/auth/sso-routing";

// "Continue with <provider>": hands the visitor to the organization's
// identity provider (lib/auth/sso.ts). With several tenants, the domain of
// the email address picks which one (lib/auth/sso-routing.ts). Better Auth
// sends them back to /api/auth/callback/<provider id>, and from there to the
// dashboard, or to the sign-in page with ?error= when it did not work.

export type { SsoOption };

/** What the sign-in page says for an ?error= the provider callback sent. */
export function describeSsoError(code: string): string {
  switch (code) {
    case "signup_closed":
    case "signup_domain_not_allowed":
      return "That address does not have an account here, and this site's sign-up rule does not let it make one. Ask an administrator.";
    case "access_denied":
      return "Sign-in was cancelled.";
    case "email_not_found":
      // Also what a sign-in with an address outside the tenant's domains
      // ends with (mapSsoProfile in lib/auth/sso.ts).
      return "Your identity provider did not share an email address this site accepts, so you could not be signed in. Check you used your work account, or ask your IT team.";
    case "unable_to_link_account":
    case "email_not_verified":
      return "An account with this address already exists and its address is not confirmed yet. Sign in with your password once, or ask an administrator.";
    case "account_already_linked_to_different_user":
      return "This sign-in is already tied to a different account here. Ask an administrator.";
    default:
      return "Single sign-on did not finish. Please try again.";
  }
}

export function SsoButton({
  email,
  label,
  onError,
  sso,
  variant = "primary",
}: {
  /** The address typed in the page's own email field, if it has one. */
  email?: string;
  label?: string;
  onError: (message: string) => void;
  sso: SsoOption;
  variant?: "primary" | "secondary";
}) {
  const [isBusy, setIsBusy] = useState(false);
  const [ownEmail, setOwnEmail] = useState("");
  const [hint, setHint] = useState<string | null>(null);
  const buttonLabel = label ?? `Continue with ${sso.name}`;
  // With several tenants and no email field on the page (password sign-in
  // off), the button brings its own, so there is still a way to choose.
  const showOwnEmail = email === undefined && ssoNeedsEmail(sso.routes);
  const typedEmail = (email ?? ownEmail).trim();

  async function start() {
    if (isBusy) {
      return;
    }

    const choice = pickSsoRoute(sso.routes, typedEmail);

    if ("problem" in choice) {
      setHint(
        choice.problem === "no_email"
          ? `Enter your work email first, then press ${buttonLabel}.`
          : `${sso.name} sign-in isn't set up for that email. ${
              showOwnEmail
                ? "Ask an administrator."
                : "Use your password instead."
            }`,
      );
      return;
    }

    setHint(null);
    setIsBusy(true);

    try {
      const origin = window.location.origin;
      const response = await fetch("/api/auth/sign-in/social", {
        body: JSON.stringify({
          callbackURL: `${origin}/dashboard`,
          errorCallbackURL: `${origin}/login`,
          newUserCallbackURL: `${origin}/dashboard`,
          provider: choice.providerId,
          // Saves picking the account again at the provider.
          ...(typedEmail.includes("@") ? { loginHint: typedEmail } : {}),
        }),
        headers: { "content-type": "application/json" },
        method: "POST",
      });
      const payload = (await response.json().catch(() => null)) as {
        url?: string;
      } | null;

      if (!response.ok || !payload?.url) {
        onError(describeSsoError(""));
        setIsBusy(false);
        return;
      }

      window.location.assign(payload.url);
    } catch {
      onError(describeSsoError(""));
      setIsBusy(false);
    }
  }

  return (
    <div className="space-y-3">
      {showOwnEmail ? (
        <FieldShell
          autoComplete="email"
          label="Work email"
          name="sso-email"
          onChange={(event) => setOwnEmail(event.target.value)}
          placeholder="jane@acmecorp.com"
          readOnly={false}
          type="email"
          value={ownEmail}
        />
      ) : null}
      <ShellButton
        className="w-full"
        loading={isBusy}
        onClick={() => void start()}
        type="button"
        variant={variant}
      >
        {buttonLabel}
      </ShellButton>
      {hint ? (
        <p className="text-sm text-(--danger)" role="alert">
          {hint}
        </p>
      ) : null}
    </div>
  );
}
