// Second factor for admin mode (CASA 3.3.1). Sign-in always lands in normal
// mode; an owner enters admin mode by typing a code from their authenticator
// app, or by setting one up first. AuthContext opens this when the server
// answers an admin-mode switch with `mfa_required` / `mfa_enrollment_required`.
// Settings reuses the enrolment steps with `enterAdmin` off.

import { type FormEvent, useState } from "react";
import {
  activateTotp,
  requestSessionMode,
  startTotpSetup,
  type TotpSetup,
} from "../api/mfa";
import "../recovery/recoverySeedModal.css";
import "./adminMfaModal.css";

type Phase = "verify" | "intro" | "scan" | "codes";

type Props = {
  /** `verify` asks for a code; `enroll` walks through setup first. */
  start: "verify" | "enroll";
  /** Open admin mode at the end (AuthContext) or only enrol (Settings). */
  enterAdmin: boolean;
  /** Called with the admin-mode token, if one was issued. */
  onFinish: (token?: string) => void;
  onCancel: () => void;
  /** Setup needs a recent sign-in; this signs out so the user can sign in again. */
  onSignInAgain: () => void;
};

function groupSecret(secret: string): string {
  return secret.replace(/(.{4})/g, "$1 ").trim();
}

export default function AdminMfaModal({
  start,
  enterAdmin,
  onFinish,
  onCancel,
  onSignInAgain,
}: Props) {
  const [phase, setPhase] = useState<Phase>(
    start === "verify" ? "verify" : "intro"
  );
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [needsSignIn, setNeedsSignIn] = useState(false);
  const [setup, setSetup] = useState<TotpSetup | null>(null);
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);
  const [adminToken, setAdminToken] = useState<string | undefined>();
  const [saved, setSaved] = useState(false);
  const [copied, setCopied] = useState(false);

  async function verify(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    const result = await requestSessionMode("admin", code.trim());
    setBusy(false);
    if (result.ok) {
      onFinish(result.token);
      return;
    }
    if (result.error === "mfa_enrollment_required") {
      setPhase("intro");
      return;
    }
    setCode("");
    setError(result.message);
  }

  async function beginSetup() {
    setBusy(true);
    setError(null);
    const result = await startTotpSetup();
    setBusy(false);
    if (result.ok) {
      setSetup(result);
      setPhase("scan");
      return;
    }
    if (result.error === "mfa_already_enabled") {
      setPhase("verify");
      return;
    }
    setNeedsSignIn(result.error === "reauth_required");
    setError(result.message);
  }

  async function activate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    const result = await activateTotp(code.trim(), enterAdmin);
    setBusy(false);
    if (!result.ok) {
      setCode("");
      setError(result.message);
      return;
    }
    setRecoveryCodes(result.recovery_codes);
    setAdminToken(result.token);
    setCode("");
    setPhase("codes");
  }

  async function copyCodes() {
    try {
      await navigator.clipboard.writeText(recoveryCodes.join("\n"));
      setCopied(true);
    } catch {
      setError("Couldn't copy. Select the codes and copy them by hand.");
    }
  }

  function downloadCodes() {
    const blob = new Blob(
      [
        "Hadal two-factor recovery codes. Each works once.\n\n" +
          recoveryCodes.join("\n") +
          "\n",
      ],
      { type: "text/plain" }
    );
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "hadal-recovery-codes.txt";
    a.click();
    URL.revokeObjectURL(url);
  }

  const codeInput = (label: string, allowRecovery: boolean) => (
    <label className="mfa-code-field">
      <span>{label}</span>
      <input
        value={code}
        onChange={(e) => setCode(e.target.value)}
        inputMode={allowRecovery ? "text" : "numeric"}
        autoComplete="one-time-code"
        autoFocus
        spellCheck={false}
        autoCapitalize="none"
        maxLength={allowRecovery ? 16 : 7}
        placeholder={allowRecovery ? "123456 or recovery code" : "123456"}
        aria-label={label}
      />
    </label>
  );

  return (
    <div className="recovery-modal-backdrop">
      <div
        className="recovery-modal mfa-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="mfa-modal-title"
      >
        {phase === "verify" && (
          <form onSubmit={verify}>
            <header>
              <h2 id="mfa-modal-title">Two-factor authentication</h2>
              <p>
                Admin mode needs a second factor. Enter the 6-digit code from
                your authenticator app, or one of your recovery codes.
              </p>
            </header>
            {codeInput("Code", true)}
            {error && <p className="recovery-error">{error}</p>}
            <div className="recovery-actions">
              <button
                type="button"
                className="recovery-secondary-btn"
                onClick={onCancel}
                disabled={busy}
              >
                Stay in normal mode
              </button>
              <button
                type="submit"
                className="recovery-primary-btn"
                disabled={busy || code.trim().length < 6}
              >
                {busy ? "Checking…" : "Verify"}
              </button>
            </div>
          </form>
        )}

        {phase === "intro" && (
          <div>
            <header>
              <h2 id="mfa-modal-title">Set up two-factor authentication</h2>
              <p>
                {enterAdmin
                  ? "Admin mode needs a second factor. "
                  : "Add a second factor to your account. "}
                You'll need an authenticator app such as Google Authenticator,
                Microsoft Authenticator, 1Password or Authy.
              </p>
            </header>
            {error && <p className="recovery-error">{error}</p>}
            <div className="recovery-actions">
              <button
                type="button"
                className="recovery-secondary-btn"
                onClick={onCancel}
                disabled={busy}
              >
                {enterAdmin ? "Stay in normal mode" : "Cancel"}
              </button>
              {needsSignIn ? (
                <button
                  type="button"
                  className="recovery-primary-btn"
                  onClick={onSignInAgain}
                >
                  Sign in again
                </button>
              ) : (
                <button
                  type="button"
                  className="recovery-primary-btn"
                  onClick={beginSetup}
                  disabled={busy}
                >
                  {busy ? "Starting…" : "Set up"}
                </button>
              )}
            </div>
          </div>
        )}

        {phase === "scan" && setup && (
          <form onSubmit={activate}>
            <header>
              <h2 id="mfa-modal-title">Scan with your authenticator app</h2>
              <p>
                Scan the QR code, or enter the key by hand. Then type the
                6-digit code the app shows.
              </p>
            </header>
            <div className="mfa-scan">
              <img
                className="mfa-qr"
                src={`data:image/svg+xml;utf8,${encodeURIComponent(setup.qr_svg)}`}
                alt="QR code for your authenticator app"
                width={200}
                height={200}
              />
              <div className="mfa-secret">
                <span>Key</span>
                <code data-testid="mfa-secret">
                  {groupSecret(setup.secret)}
                </code>
                <a href={setup.otpauth_uri}>Open in authenticator app</a>
              </div>
            </div>
            {codeInput("Code from the app", false)}
            {error && <p className="recovery-error">{error}</p>}
            <div className="recovery-actions">
              <button
                type="button"
                className="recovery-secondary-btn"
                onClick={onCancel}
                disabled={busy}
              >
                Cancel
              </button>
              <button
                type="submit"
                className="recovery-primary-btn"
                disabled={busy || code.replace(/\D/g, "").length !== 6}
              >
                {busy ? "Checking…" : "Turn on"}
              </button>
            </div>
          </form>
        )}

        {phase === "codes" && (
          <div>
            <header>
              <h2 id="mfa-modal-title">Save your recovery codes</h2>
              <p>
                If you lose your phone, each of these codes gets you in once.
                <strong> They won't be shown again.</strong>
              </p>
            </header>
            <ul className="mfa-recovery-codes" aria-label="Recovery codes">
              {recoveryCodes.map((c) => (
                <li key={c}>
                  <code>{c}</code>
                </li>
              ))}
            </ul>
            <div className="mfa-code-actions">
              <button
                type="button"
                className="recovery-secondary-btn"
                onClick={copyCodes}
              >
                {copied ? "Copied" : "Copy"}
              </button>
              <button
                type="button"
                className="recovery-secondary-btn"
                onClick={downloadCodes}
              >
                Download
              </button>
            </div>
            <label className="mfa-saved">
              <input
                type="checkbox"
                checked={saved}
                onChange={(e) => setSaved(e.target.checked)}
              />
              I've saved these codes somewhere safe
            </label>
            {error && <p className="recovery-error">{error}</p>}
            <div className="recovery-actions">
              <button
                type="button"
                className="recovery-primary-btn"
                disabled={!saved}
                onClick={() => onFinish(adminToken)}
              >
                Done
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
