// Shown once, right after a brand-new Google signup saves its recovery phrase:
// the account has no password yet, so this lets the user add one and sign in
// with email + password too. Same server call and key handling as the
// "Create password" card in Settings → Profile, which is also where a skipped
// password can be added later.

import { useState } from "react";
import { changePassword } from "../api/Auth";
import { buildLoginWrapForPassword } from "../orgKeys/memberLogin";
import {
  PASSWORD_LENGTH_MESSAGE,
  passwordTooShort,
} from "../auth/passwordPolicy";
import "./recoverySeedModal.css";

interface Props {
  userId: number;
  email: string;
  onDone: () => void;
}

export default function CreatePasswordModal({ userId, email, onDone }: Props) {
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const submit = async () => {
    if (passwordTooShort(password)) {
      setError(PASSWORD_LENGTH_MESSAGE);
      return;
    }
    if (password !== confirm) {
      setError("Passwords do not match");
      return;
    }
    setSaving(true);
    setError(null);
    try {
      // Wraps this device's private key under the new password, so signing in
      // with it on another browser unlocks the account without the phrase.
      const loginWrap = await buildLoginWrapForPassword(
        userId,
        email,
        password
      );
      await changePassword(email, null, password, loginWrap);
      onDone();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Couldn't save the password"
      );
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="recovery-modal-backdrop" role="dialog" aria-modal="true">
      <form
        className="recovery-modal create-password-modal"
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <header>
          <h2>Create a password</h2>
          <p>
            You signed up with Google. Add a password so you can also sign in
            with <strong className="create-password-email">{email}</strong> and
            a password.
          </p>
        </header>

        <label className="create-password-field">
          <span>Password</span>
          <input
            type="password"
            autoComplete="new-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoFocus
          />
        </label>
        <label className="create-password-field">
          <span>Confirm password</span>
          <input
            type="password"
            autoComplete="new-password"
            value={confirm}
            onChange={(e) => setConfirm(e.target.value)}
          />
        </label>

        {error && (
          <p className="recovery-error" role="alert">
            {error}
          </p>
        )}

        <div className="recovery-actions">
          <button
            type="button"
            className="recovery-copy-btn"
            onClick={onDone}
            disabled={saving}
          >
            Skip for now
          </button>
          <button
            type="submit"
            className="recovery-primary-btn"
            disabled={saving}
          >
            {saving ? "Saving…" : "Create password"}
          </button>
        </div>
      </form>
    </div>
  );
}
