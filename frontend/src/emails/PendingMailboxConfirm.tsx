import { useEffect, useState } from "react";
import Modal from "../components/Modal";
import {
  cancelPendingMailbox,
  confirmPendingMailbox,
  getPendingMailbox,
  providerLabel,
  type PendingMailbox,
} from "../api/pendingMailbox";

interface Props {
  /** The one-time id from `#pending_mailbox=` on the OAuth return. */
  grantId: string;
  /** The signed-in Hadal account, named in the question. */
  accountEmail?: string;
  onConnected: () => void;
  onError: (message: string) => void;
  /** Called once the dialog is finished, whatever the outcome. */
  onDone: () => void;
}

// Asks the signed-in user to confirm a mailbox the provider just authorized.
// The server attaches it only if this session started the connect; a grant
// opened by any other account is refused and destroyed.
export default function PendingMailboxConfirm({
  grantId,
  accountEmail,
  onConnected,
  onError,
  onDone,
}: Props) {
  const [mailbox, setMailbox] = useState<PendingMailbox | null>(null);
  const [working, setWorking] = useState(false);

  useEffect(() => {
    let cancelled = false;
    getPendingMailbox(grantId).then(
      (found) => {
        if (!cancelled) setMailbox(found);
      },
      (err: unknown) => {
        if (cancelled) return;
        onError(err instanceof Error ? err.message : String(err));
        onDone();
      }
    );
    return () => {
      cancelled = true;
    };
  }, [grantId, onError, onDone]);

  async function connect() {
    setWorking(true);
    try {
      await confirmPendingMailbox(grantId);
      onConnected();
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setWorking(false);
      onDone();
    }
  }

  function decline() {
    void cancelPendingMailbox(grantId);
    onDone();
  }

  return (
    <Modal isOpen={mailbox !== null} onClose={decline} title="Connect mailbox?">
      {mailbox && (
        <div className="pending-mailbox-confirm">
          <p>
            Connect <strong>{mailbox.email}</strong> (
            {providerLabel(mailbox.provider)}) to your Hadal account
            {accountEmail ? (
              <>
                {" "}
                <strong>{accountEmail}</strong>
              </>
            ) : null}
            ?
          </p>
          <p className="pending-mailbox-hint">
            Only connect it if you started this yourself just now. Hadal will be
            able to read, send and organize mail in this mailbox.
          </p>
          <div className="pending-mailbox-actions">
            <button
              type="button"
              className="u-btn-secondary"
              onClick={decline}
              disabled={working}
            >
              Cancel
            </button>
            <button
              type="button"
              className="u-btn-primary"
              onClick={() => void connect()}
              disabled={working}
            >
              {working ? "Connecting…" : "Connect"}
            </button>
          </div>
        </div>
      )}
    </Modal>
  );
}
