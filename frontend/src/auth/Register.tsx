import { useState } from "react";
import type { FormEvent } from "react";
import { register } from "../api/Auth";
import { useNavigate, useSearchParams, Link } from "react-router-dom";
import { getApiBase } from "../config";
import {
  MIN_PASSWORD_LENGTH,
  PASSWORD_LENGTH_MESSAGE,
  passwordTooShort,
} from "./passwordPolicy";
import PublicHeader from "../components/PublicHeader";
import { usePublicTheme } from "../theme/usePublicTheme";
import "./login.css"; // ✅ reuse styles

export default function Register() {
  const { mode: publicTheme } = usePublicTheme();
  const [params] = useSearchParams();
  const [firstName, setFirstName] = useState("");
  const [lastName, setLastName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [error, setError] = useState(() =>
    params.get("error") === "email_exists"
      ? "This email is already registered. Please log in instead."
      : ""
  );
  const [submitting, setSubmitting] = useState(false);
  const navigate = useNavigate();

  const handleGmailSignup = () => {
    window.location.href = `${getApiBase()}/gmail/login?mode=signup`;
  };

  const handleOutlookSignup = () => {
    window.location.href = `${getApiBase()}/outlook/login?mode=signup`;
  };

  const handleRegister = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    setError("");

    // `required` lets spaces through; a name of only spaces isn't one.
    if (!firstName.trim() || !lastName.trim()) {
      setError("Please enter your first and last name.");
      return;
    }

    if (passwordTooShort(password)) {
      setError(`${PASSWORD_LENGTH_MESSAGE}.`);
      return;
    }

    if (password !== confirmPassword) {
      setError("Passwords do not match.");
      return;
    }

    setSubmitting(true);
    try {
      // The account is created unverified: the user must enter the emailed 6-digit
      // code before they can log in, and that first login is what sets up the E2E
      // keypair and recovery phrase. No auto-login.
      await register(email, password, confirmPassword, "full", {
        firstName,
        lastName,
      });
      void navigate(`/verify-email?email=${encodeURIComponent(email)}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Registration failed");
      setSubmitting(false);
    }
  };

  return (
    <div
      className="login-page login-page--framed"
      data-public-theme={publicTheme}
    >
      <PublicHeader showActions={false} />
      <div className="login-page-body">
        <form className="login-card" onSubmit={handleRegister}>
          <h2>Create account </h2>
          <p className="subtitle">Join Fluxze to get started</p>
          <p className="auth-required-note">
            <span aria-hidden="true">*</span> Required
          </p>

          <div className="auth-name-row">
            <input
              type="text"
              placeholder="First name *"
              aria-label="First name"
              autoComplete="given-name"
              value={firstName}
              onChange={(e) => setFirstName(e.target.value)}
              maxLength={100}
              required
            />
            <input
              type="text"
              placeholder="Last name *"
              aria-label="Last name"
              autoComplete="family-name"
              value={lastName}
              onChange={(e) => setLastName(e.target.value)}
              maxLength={100}
              required
            />
          </div>

          <input
            type="email"
            placeholder="Email *"
            aria-label="Email"
            autoComplete="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            required
          />

          <input
            type="password"
            placeholder={`Password (at least ${MIN_PASSWORD_LENGTH} characters)`}
            aria-label="Password"
            autoComplete="new-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            required
          />

          <input
            type="password"
            placeholder="Confirm Password"
            aria-label="Confirm password"
            autoComplete="new-password"
            value={confirmPassword}
            onChange={(e) => setConfirmPassword(e.target.value)}
            required
          />

          <button type="submit" disabled={submitting}>
            {submitting ? "Creating…" : "Register"}
          </button>

          <div className="auth-divider">
            <span>or sign up with</span>
          </div>

          <div className="auth-oauth-row">
            <button
              type="button"
              className="google-btn"
              aria-label="Sign up with Google"
              onClick={handleGmailSignup}
            >
              Gmail
            </button>
            <button
              type="button"
              className="outlook-btn"
              aria-label="Sign up with Outlook"
              onClick={handleOutlookSignup}
            >
              Outlook
            </button>
          </div>

          {error && <p className="error">{error}</p>}

          <p className="switch-auth">
            Already have an account? <Link to="/login">Login</Link>
          </p>
        </form>
      </div>
    </div>
  );
}
