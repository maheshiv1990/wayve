import { useCallback, useEffect, useState } from "react";
import {
  deleteAccount,
  getAccounts,
  getGmailConnectUrl,
  getOutlookConnectUrl,
} from "../api/email";
import { type EmailAccount } from "../emails/types";
import { BrandIcon } from "./BrandIcon";

type ConnectProvider = "gmail" | "outlook";

// The only hosts a connect may send the browser to: each provider's OAuth
// consent page. Anything else the API returns is refused (CASA 5.1.2).
const OAUTH_HOSTS: Record<ConnectProvider, string> = {
  gmail: "accounts.google.com",
  outlook: "login.microsoftonline.com",
};

const checkedOAuthUrl = (provider: ConnectProvider, raw: string): string => {
  const url = new URL(raw);
  if (url.protocol !== "https:" || url.hostname !== OAUTH_HOSTS[provider]) {
    throw new Error("Unexpected sign-in address; the connect was stopped.");
  }
  return url.toString();
};

// How a mailbox's `provider` reads in its row. Rows from a server that doesn't
// send the field yet fall back to Gmail, the default provider.
const providerInfo = (provider?: string) => {
  if (provider === "microsoft") return { label: "Outlook", icon: "outlook" };
  if (provider === "imap") return { label: "IMAP", icon: "" };
  return { label: "Gmail", icon: "gmail" };
};

const RemoveIcon = () => (
  <svg
    viewBox="0 0 24 24"
    width="15"
    height="15"
    fill="none"
    stroke="currentColor"
    strokeWidth="1.8"
    strokeLinecap="round"
    strokeLinejoin="round"
    aria-hidden="true"
  >
    <rect x="3" y="5" width="18" height="14" rx="2" />
    <path d="m3 8 9 6 9-6" />
    <path d="M4 3 20 21" />
  </svg>
);

const ArrowIcon = () => (
  <svg
    viewBox="0 0 24 24"
    width="14"
    height="14"
    fill="none"
    stroke="currentColor"
    strokeWidth="2"
    strokeLinecap="round"
    strokeLinejoin="round"
    aria-hidden="true"
  >
    <path d="M7 17 17 7" />
    <path d="M8 7h9v9" />
  </svg>
);

/**
 * The mailboxes connected to this user, with Remove per row, and the Gmail and
 * Outlook connect rows. Connecting uses the same per-user OAuth flow as the
 * emails page: the backend callback parks the grant and returns to
 * `/emails#pending_mailbox=…`, where the signed-in user confirms it
 * (PendingMailboxConfirm).
 */
export default function GmailPanel({
  onChange,
}: {
  onChange?: (connected: boolean) => void;
}) {
  const [accounts, setAccounts] = useState<EmailAccount[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState<ConnectProvider | null>(null);
  const [removingId, setRemovingId] = useState<number | null>(null);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const list = await getAccounts<EmailAccount>();
      // Shared inboxes the user is merely a member of aren't their own connection.
      const owned = list.filter((a) => a.is_owner !== false);
      setAccounts(owned);
      onChange?.(owned.length > 0);
    } catch {
      setAccounts([]);
    } finally {
      setLoading(false);
    }
  }, [onChange]);

  // Deferred to a microtask so the effect body doesn't synchronously setState.
  useEffect(() => {
    const timer = window.setTimeout(() => void load(), 0);
    return () => window.clearTimeout(timer);
  }, [load]);

  const connect = async (provider: ConnectProvider) => {
    setError("");
    setBusy(provider);
    try {
      const raw =
        provider === "outlook"
          ? await getOutlookConnectUrl()
          : await getGmailConnectUrl();
      // casa-allow: open-redirect -- target is pinned to the provider's OAuth host by checkedOAuthUrl
      window.location.assign(checkedOAuthUrl(provider, raw));
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : `Could not start the ${provider === "outlook" ? "Outlook" : "Gmail"} connect.`
      );
      setBusy(null);
    }
  };

  const remove = async (account: EmailAccount) => {
    if (
      !confirm(`Disconnect ${account.email}? Synced messages will be removed.`)
    ) {
      return;
    }
    setError("");
    setRemovingId(account.id);
    try {
      await deleteAccount(account.id);
      const next = accounts.filter((a) => a.id !== account.id);
      setAccounts(next);
      onChange?.(next.length > 0);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Failed to remove the account."
      );
    } finally {
      setRemovingId(null);
    }
  };

  if (loading) return null;

  const hasGmail = accounts.some(
    (a) => providerInfo(a.provider).label === "Gmail"
  );

  return (
    <div className="mail-accounts">
      <div>
        <h3 className="mail-accounts-title">Accounts</h3>
        <p className="mail-accounts-subtitle">
          Connect email accounts and manage their sync with Fluxze.
        </p>
      </div>

      {error && <p className="integrations-error">{error}</p>}

      <ul className="mail-accounts-list">
        {accounts.map((account) => {
          const info = providerInfo(account.provider);
          return (
            <li key={account.id} className="mail-accounts-row">
              <span className="mail-accounts-icon">
                {info.icon ? <BrandIcon name={info.icon} /> : "📧"}
              </span>
              <span className="mail-accounts-main">
                <span className="mail-accounts-email" title={account.email}>
                  {account.email}
                </span>
                {account.is_primary && (
                  <span className="mail-accounts-primary">Primary</span>
                )}
                <span className="mail-accounts-provider">{info.label}</span>
              </span>
              {/* The server refuses to remove the primary mailbox, so it isn't offered. */}
              {!account.is_primary && (
                <button
                  type="button"
                  className="mail-accounts-action mail-accounts-remove"
                  onClick={() => void remove(account)}
                  disabled={removingId === account.id}
                  aria-label={`Remove ${account.email}`}
                >
                  <span className="mail-accounts-remove-icon">
                    <RemoveIcon />
                  </span>
                  {removingId === account.id ? "Removing…" : "Remove"}
                </button>
              )}
            </li>
          );
        })}

        <li className="mail-accounts-row">
          <span className="mail-accounts-icon">
            <BrandIcon name="gmail" />
          </span>
          <span className="mail-accounts-main mail-accounts-main--stacked">
            <span className="mail-accounts-heading">
              {hasGmail
                ? "Connect another Google Workspace account"
                : "Connect a Google Workspace account"}
            </span>
            <span className="mail-accounts-hint">
              Sync a Gmail or Google Workspace inbox into Fluxze Email.
            </span>
          </span>
          <button
            type="button"
            className="mail-accounts-action"
            onClick={() => void connect("gmail")}
            disabled={busy !== null}
            aria-label="Connect Gmail account"
          >
            {busy === "gmail" ? "Connecting…" : "Connect"}
            <ArrowIcon />
          </button>
        </li>

        <li className="mail-accounts-row">
          <span className="mail-accounts-icon">
            <BrandIcon name="outlook" />
          </span>
          <span className="mail-accounts-main mail-accounts-main--stacked">
            <span className="mail-accounts-heading">
              Connect an Outlook account
              <span className="mail-accounts-beta">Beta</span>
            </span>
            <span className="mail-accounts-hint">
              Sync an Outlook.com or Microsoft 365 inbox into Fluxze Email.
            </span>
          </span>
          <button
            type="button"
            className="mail-accounts-action"
            onClick={() => void connect("outlook")}
            disabled={busy !== null}
            aria-label="Connect Outlook account"
          >
            {busy === "outlook" ? "Connecting…" : "Connect"}
            <ArrowIcon />
          </button>
        </li>
      </ul>

      <p className="mail-accounts-note">
        Connecting authorizes Fluxze to read, send, and manage your mail (and
        read your calendar). On a Google Workspace account, if Google blocks the
        grant your Workspace administrator must first mark the Fluxze app as
        trusted for your domain.
      </p>
    </div>
  );
}
