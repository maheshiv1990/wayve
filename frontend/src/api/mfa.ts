// Two-factor (TOTP) endpoints. Admin mode needs a code from the factor
// (backend `routes/mfa.rs`, CASA 3.3.1). Every call returns the server's
// `error` code and `message` instead of throwing on a refusal, so the modal can
// tell "wrong code" from "set it up first" from "locked".
import { apiFetch } from "./client";

export type MfaStatus = {
  enabled: boolean;
  recovery_codes_remaining: number;
  admin_eligible: boolean;
};

export type MfaRefusal = { ok: false; error: string; message: string };
export type MfaResult<T> = ({ ok: true } & T) | MfaRefusal;

export type TotpSetup = { secret: string; otpauth_uri: string; qr_svg: string };

async function post<T>(path: string, body: unknown): Promise<MfaResult<T>> {
  let res: Response;
  try {
    res = await apiFetch(path, {
      method: "POST",
      preserve401: true,
      preserve403: true,
      body: JSON.stringify(body),
    });
  } catch (err) {
    // apiFetch throws for every other non-2xx, with the server's error code or
    // message as the Error message.
    const text = err instanceof Error ? err.message : "Request failed";
    return { ok: false, error: text, message: messageFor(text) };
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    return {
      ok: false,
      error: data?.error ?? `http_${res.status}`,
      message: data?.message ?? "Request failed",
    };
  }
  return { ok: true, ...(data as T) };
}

function messageFor(code: string): string {
  switch (code) {
    case "mfa_locked":
      return "Too many wrong codes. Try again later.";
    case "mfa_already_enabled":
      return "Two-factor authentication is already on.";
    case "mfa_setup_required":
      return "Start two-factor setup first.";
    default:
      return code;
  }
}

export async function getMfaStatus(): Promise<MfaStatus> {
  const res = await apiFetch("/api/mfa/status");
  return res.json();
}

export function startTotpSetup() {
  return post<TotpSetup>("/api/mfa/totp/setup", {});
}

export function activateTotp(code: string, enterAdmin: boolean) {
  return post<{ recovery_codes: string[]; token?: string; mode?: string }>(
    "/api/mfa/totp/activate",
    { code, enter_admin: enterAdmin }
  );
}

export function disableTotp(code: string) {
  return post<{ token: string; mode: string }>("/api/mfa/totp/disable", {
    code,
  });
}

/** Switch the session mode. Admin needs `code` once the factor is on. */
export function requestSessionMode(mode: "normal" | "admin", code?: string) {
  return post<{ token: string; mode: string }>("/api/session/mode", {
    mode,
    ...(code ? { code } : {}),
  });
}
