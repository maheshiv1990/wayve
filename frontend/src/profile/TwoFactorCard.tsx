// Settings card for the TOTP second factor that admin mode needs (CASA 3.3.1).
// Shown to accounts that can enter admin mode, and to anyone who has the
// factor on.
import { type FormEvent, useEffect, useState } from "react";
import { disableTotp, getMfaStatus, type MfaStatus } from "../api/mfa";
import AdminMfaModal from "../auth/AdminMfaModal";
import { setAuthToken } from "../auth/token";
import { useAuth } from "../auth/useAuth";

export default function TwoFactorCard() {
  const { user, refresh, logout, switchMode } = useAuth();
  const [status, setStatus] = useState<MfaStatus | null>(null);
  const [enrolling, setEnrolling] = useState(false);
  const [disabling, setDisabling] = useState(false);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = () =>
    getMfaStatus()
      .then(setStatus)
      .catch(() => setStatus(null));

  useEffect(() => {
    void load();
  }, []);

  if (!status || (!status.admin_eligible && !status.enabled)) return null;

  async function turnOff(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    const result = await disableTotp(code.trim());
    setBusy(false);
    if (!result.ok) {
      setCode("");
      setError(result.message);
      return;
    }
    setAuthToken(result.token);
    setDisabling(false);
    setCode("");
    await refresh();
    await load();
  }

  return (
    <section className="settings-card">
      <h2 className="settings-card-title">Two-factor authentication</h2>
      <div className="settings-rows">
        <div className="settings-usage-row">
          <span>
            {status.enabled
              ? `On · ${status.recovery_codes_remaining} recovery code${
                  status.recovery_codes_remaining === 1 ? "" : "s"
                } left`
              : "Off · admin mode needs it"}
          </span>
          {status.enabled ? (
            <span style={{ display: "flex", gap: 8 }}>
              {status.admin_eligible && user?.mode !== "admin" && (
                <button
                  type="button"
                  className="settings-billing-link"
                  onClick={() => switchMode("admin").catch(() => {})}
                >
                  Enter admin mode
                </button>
              )}
              <button
                type="button"
                className="settings-billing-link"
                onClick={() => {
                  setDisabling((v) => !v);
                  setError(null);
                  setCode("");
                }}
              >
                Turn off
              </button>
            </span>
          ) : (
            <button
              type="button"
              className="settings-billing-link"
              onClick={() => setEnrolling(true)}
            >
              Set up
            </button>
          )}
        </div>
        {disabling && (
          <form
            className="settings-usage-row"
            onSubmit={turnOff}
            style={{ gap: 8, flexWrap: "wrap" }}
          >
            <input
              value={code}
              onChange={(e) => setCode(e.target.value)}
              autoComplete="one-time-code"
              placeholder="Code or recovery code"
              aria-label="Code to turn off two-factor authentication"
              autoFocus
            />
            <button
              type="submit"
              className="settings-billing-link"
              disabled={busy || code.trim().length < 6}
            >
              {busy ? "Turning off…" : "Confirm"}
            </button>
            {status.admin_eligible && (
              <small style={{ flexBasis: "100%" }}>
                Without it you can't use admin mode.
              </small>
            )}
          </form>
        )}
        {error && <p className="recovery-error">{error}</p>}
      </div>
      {enrolling && (
        <AdminMfaModal
          start="enroll"
          enterAdmin={status.admin_eligible}
          onFinish={(token) => {
            setEnrolling(false);
            if (token) setAuthToken(token);
            void refresh();
            void load();
          }}
          onCancel={() => {
            setEnrolling(false);
            void load();
          }}
          onSignInAgain={() => {
            setEnrolling(false);
            logout();
          }}
        />
      )}
    </section>
  );
}
