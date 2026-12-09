// Blocking modal that unwraps the server-stored envelope from the user's 24-word
// phrase to restore the local keypair. AuthContext opens it right after login
// when IndexedDB has no keys, so encrypted features are never used keyless.
//
// "password_only" accounts cannot restore this way — the server holds only a
// throwaway credential, not the real private key — so AuthContext suppresses the
// modal for them.

import { FormEvent, useState } from "react";
import {
  MNEMONIC_WORD_COUNT,
  mnemonicToEntropy,
  normalizeMnemonicInput,
} from "../crypto/mnemonic";
import { unwrapKeysFromRecovery } from "../crypto/recovery";
import { fetchWrappedKey } from "../api/recovery";
import "./recoverySeedModal.css";

type Props = {
  userId: number;
  email: string;
  onUnlocked: () => void;
  // Replaces the keys with new ones and shows a new phrase. Rejects (with a
  // message to show) when the password is wrong or the account can't do it.
  onStartFresh: (password: string) => Promise<void>;
  onLogout: () => void;
};

export default function RecoverPromptModal({
  userId,
  email,
  onUnlocked,
  onStartFresh,
  onLogout,
}: Props) {
  const [mnemonic, setMnemonic] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [freshMode, setFreshMode] = useState(false);
  const [password, setPassword] = useState("");
  const [understood, setUnderstood] = useState(false);

  async function handleStartFresh(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await onStartFresh(password);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Couldn't start fresh");
    } finally {
      setBusy(false);
    }
  }

  if (freshMode) {
    return (
      <div className="recovery-modal-backdrop">
        <div className="recovery-modal">
          <header>
            <h2>Start fresh without your phrase</h2>
            <p>
              You'll get new encryption keys and a new {MNEMONIC_WORD_COUNT}
              -word recovery phrase. Messages, notes and files encrypted with
              your old keys <strong>can't be opened</strong> with the new ones.
              If you find your old phrase later, it will no longer work here.
            </p>
            <p>
              In an organization? Ask your admin to reset your password
              instead: that restores your old keys and keeps your data.
            </p>
          </header>

          <form onSubmit={handleStartFresh}>
            <input
              type="password"
              placeholder="Your current password"
              aria-label="Your current password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete="current-password"
              required
              autoFocus
              style={{
                width: "100%",
                padding: "12px",
                border: "1px solid var(--color-input-border)",
                borderRadius: "8px",
                marginBottom: "12px",
                boxSizing: "border-box",
                background: "var(--color-surface)",
                color: "var(--color-text-primary)",
              }}
            />
            <label style={{ display: "flex", gap: "8px", marginBottom: "12px" }}>
              <input
                type="checkbox"
                checked={understood}
                onChange={(e) => setUnderstood(e.target.checked)}
              />
              I understand my old encrypted data will stay locked.
            </label>

            {error && <p className="recovery-error">{error}</p>}

            <div className="recovery-actions">
              <button
                type="button"
                className="recovery-secondary-btn"
                onClick={() => {
                  setFreshMode(false);
                  setError(null);
                  setPassword("");
                }}
                disabled={busy}
              >
                Back
              </button>
              <button
                type="submit"
                className="recovery-primary-btn"
                disabled={busy || !understood || !password}
              >
                {busy ? "Checking…" : "Start fresh"}
              </button>
            </div>
          </form>
        </div>
      </div>
    );
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    setBusy(true);
    try {
      // Validate locally first so we don't hit the server with garbage.
      const entropy = await mnemonicToEntropy(normalizeMnemonicInput(mnemonic));

      const envelope = await fetchWrappedKey();
      if (!envelope) {
        setError(
          "No recovery key is stored for this account. " +
            "If you signed up before recovery was added, ask support."
        );
        return;
      }

      await unwrapKeysFromRecovery(envelope, entropy, userId, email);
      onUnlocked();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Recovery failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="recovery-modal-backdrop">
      <div className="recovery-modal">
        <header>
          <h2>Enter your recovery phrase</h2>
          <p>
            This device doesn't have your encryption keys yet. Paste the{" "}
            {MNEMONIC_WORD_COUNT}-word phrase you saved at registration to
            unlock your encrypted chat, notes, and email on this device. The
            phrase never leaves your browser.
          </p>
        </header>

        <form onSubmit={handleSubmit}>
          <textarea
            value={mnemonic}
            onChange={(e) => setMnemonic(e.target.value)}
            placeholder={Array.from({ length: MNEMONIC_WORD_COUNT })
              .map((_, i) => `word${i + 1}`)
              .join(" ")}
            rows={6}
            autoFocus
            spellCheck={false}
            autoCapitalize="none"
            style={{
              width: "100%",
              fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace",
              fontSize: "0.95rem",
              padding: "12px",
              border: "1px solid var(--color-input-border)",
              borderRadius: "8px",
              marginBottom: "12px",
              boxSizing: "border-box",
              background: "var(--color-surface)",
              color: "var(--color-text-primary)",
            }}
          />

          {error && <p className="recovery-error">{error}</p>}

          <p style={{ margin: "0 0 12px" }}>
            <button
              type="button"
              className="recovery-link-btn"
              onClick={() => {
                setFreshMode(true);
                setError(null);
              }}
              disabled={busy}
              style={{
                background: "none",
                border: "none",
                padding: 0,
                color: "var(--color-brand-indigo-from)",
                textDecoration: "underline",
                cursor: "pointer",
              }}
            >
              Don't have your phrase?
            </button>
          </p>

          <div className="recovery-actions">
            <button
              type="button"
              className="recovery-secondary-btn"
              onClick={onLogout}
              disabled={busy}
            >
              Log out
            </button>
            <button
              type="submit"
              className="recovery-primary-btn"
              disabled={busy}
            >
              {busy ? "Unlocking…" : "Unlock"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
