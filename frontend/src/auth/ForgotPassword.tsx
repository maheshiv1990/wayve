import { useState } from "react";
import type { FormEvent } from "react";
import { Link } from "react-router-dom";
import "./login.css";
import { forgotPassword } from "../api/Auth";
import { usePublicTheme } from "../theme/usePublicTheme";
import PublicHeader from "../components/PublicHeader";
import { isDesktopApp } from "../utils/desktop";

// Two ways back in. The emailed link sets a new password, but the encrypted
// data stays locked until the user enters their 24-word phrase (or starts fresh
// with new keys). The phrase route resets the password AND keeps the data.
export default function ForgotPassword() {
  const { mode: publicTheme } = usePublicTheme();
  const [email, setEmail] = useState("");
  const [status, setStatus] = useState<"idle" | "sending" | "sent">("idle");
  const [error, setError] = useState("");

  const submit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    setError("");
    setStatus("sending");
    try {
      await forgotPassword(email.trim());
      setStatus("sent");
    } catch (err: unknown) {
      setStatus("idle");
      setError(
        err instanceof Error ? err.message : "Couldn't send the email. Try again."
      );
    }
  };

  return (
    <div
      className="login-page login-page--framed"
      data-public-theme={publicTheme}
    >
      {/* No marketing chrome in the desktop (Electron) shell, as on Login. */}
      {!isDesktopApp() && <PublicHeader showActions={false} />}
      <div className="login-page-body">
        <div className="login-card">
          <h2>Forgot password?</h2>

          {status === "sent" ? (
            <p className="subtitle" role="status">
              If an account with a password exists for that address, we've sent
              a reset link to it. The link works once and expires in 10 minutes.
            </p>
          ) : (
            <form onSubmit={submit}>
              <p className="subtitle">
                Enter your email and we'll send you a link to set a new
                password.
              </p>
              <input
                type="email"
                placeholder="Email"
                aria-label="Email"
                autoComplete="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
              />
              <button type="submit" disabled={status === "sending"}>
                {status === "sending" ? "Sending…" : "Email me a reset link"}
              </button>
              {error && <p className="error">{error}</p>}
            </form>
          )}

          <p className="subtitle">
            Hadal is end-to-end encrypted, so a new password alone doesn't
            unlock your messages, notes and files: you'll be asked for your
            24-word recovery phrase after signing in. Have it now? Resetting with
            the phrase sets a new password and keeps everything unlocked.
          </p>
          <Link to="/recover-with-mnemonic" className="login-primary-link">
            <button type="button">Reset with recovery phrase</button>
          </Link>

          <p className="switch-auth">
            <Link to="/login">Back to login</Link>
          </p>
        </div>
      </div>
    </div>
  );
}
