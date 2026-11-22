// First-time display of the org master key's 24-word phrase. Reached at
// /organization/recovery-key/bootstrap?org=<id> after the owner finishes
// /api/organizations self-serve creation. The key is already saved on the
// server before the words are shown, so there is no re-type step: the owner
// copies or downloads the phrase and continues, as with the personal one.

import { useEffect, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { useAuth } from "../auth/useAuth";
import { bootstrapOrgMasterKey } from "./orgKeypair";
import { getOrgKeys } from "./api";
import { copyText } from "../utils/clipboard";
import "../recovery/recoverySeedModal.css";

type Phase =
  | { kind: "loading" }
  | { kind: "already_done" }
  | { kind: "display"; mnemonic: string[] }
  | { kind: "error"; message: string };

export default function BootstrapPage() {
  const { user } = useAuth();
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const orgIdParam = params.get("org");
  const orgId = orgIdParam ? Number(orgIdParam) : NaN;

  const [phase, setPhase] = useState<Phase>({ kind: "loading" });
  const [copyState, setCopyState] = useState<"idle" | "copied" | "failed">(
    "idle"
  );

  const copyPhrase = async (words: string[]) => {
    const ok = await copyText(words.join(" "));
    setCopyState(ok ? "copied" : "failed");
    window.setTimeout(() => setCopyState("idle"), 2000);
  };

  const downloadMnemonic = (words: string[]) => {
    // Just the phrase, space-separated: exactly what the restore form takes.
    const body = `${words.join(" ")}\n`;
    const blob = new Blob([body], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `hadal-org-recovery-key.txt`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  useEffect(() => {
    if (!user) return;
    if (!Number.isFinite(orgId)) {
      setPhase({
        kind: "error",
        message: "Missing or invalid ?org parameter.",
      });
      return;
    }
    let cancelled = false;
    // Idempotency guard. The backend rejects a re-bootstrap with a 400, which
    // would surface as a misleading "Bootstrap failed" for an org that is in
    // fact set up, so probe GET /keys first.
    void (async () => {
      try {
        await getOrgKeys(orgId);
        if (!cancelled) setPhase({ kind: "already_done" });
        return;
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        const notBootstrapped =
          message.includes("404") || /not[_ ]found/i.test(message);
        if (!notBootstrapped) {
          if (!cancelled) setPhase({ kind: "error", message });
          return;
        }
      }
      try {
        const result = await bootstrapOrgMasterKey(orgId, user.id, user.email);
        if (cancelled) return;
        setPhase({ kind: "display", mnemonic: result.mnemonic.split(/\s+/) });
      } catch (err) {
        if (cancelled) return;
        const message =
          err instanceof Error
            ? err.message
            : "Failed to bootstrap the organization recovery key.";
        setPhase({ kind: "error", message });
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [user, orgId]);

  if (!user) {
    return (
      <div className="recovery-modal-backdrop" role="dialog" aria-modal="true">
        <div className="recovery-modal">
          <header>
            <h2>Sign in required</h2>
            <p>
              You must be signed in to bootstrap your organization recovery key.
            </p>
          </header>
        </div>
      </div>
    );
  }

  if (phase.kind === "loading") {
    return (
      <div className="recovery-modal-backdrop" role="dialog" aria-modal="true">
        <div className="recovery-modal">
          <header>
            <h2>Setting up your organization recovery key</h2>
            <p>
              Generating your encryption keypair and the 24-word recovery
              phrase. This can take up to 20 seconds on a fresh browser — please
              don't close this tab.
            </p>
          </header>
        </div>
      </div>
    );
  }

  if (phase.kind === "error") {
    return (
      <div className="recovery-modal-backdrop" role="dialog" aria-modal="true">
        <div className="recovery-modal">
          <header>
            <h2>Bootstrap failed</h2>
          </header>
          <p className="recovery-error">{phase.message}</p>
          <div className="recovery-actions">
            <button
              type="button"
              className="recovery-copy-btn"
              onClick={() => navigate("/organization/home")}
            >
              Back
            </button>
            <button
              type="button"
              className="recovery-primary-btn"
              onClick={() => window.location.reload()}
            >
              Retry
            </button>
          </div>
        </div>
      </div>
    );
  }

  if (phase.kind === "already_done") {
    return (
      <div className="recovery-modal-backdrop" role="dialog" aria-modal="true">
        <div className="recovery-modal">
          <header>
            <h2>Recovery key already set up</h2>
            <p>
              Your organization recovery key was bootstrapped on a previous
              visit. The 24-word phrase is shown only once at creation — Hadal
              cannot display it again. If you didn't save it, contact your
              platform administrator to rotate the key.
            </p>
          </header>
          <div className="recovery-actions">
            <button
              type="button"
              className="recovery-primary-btn"
              onClick={() => navigate("/organization/home", { replace: true })}
            >
              Go to organization home
            </button>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="recovery-modal-backdrop" role="dialog" aria-modal="true">
      <div className="recovery-modal">
        <header>
          <h2>🔑 Your organization recovery key</h2>
          <p className="recovery-warning">
            Write these 24 words on paper and store them somewhere physically
            secure. Hadal cannot recover this for you. Without these words, if
            you lose access to every browser you've used, you cannot decrypt any
            departing-member data — ever.
          </p>
        </header>

        <div className="recovery-grid">
          {phase.mnemonic.map((word, i) => (
            <div className="recovery-cell" key={i}>
              <span className="recovery-index">{i + 1}.</span>
              <span className="recovery-word">{word}</span>
            </div>
          ))}
        </div>

        <div className="recovery-actions">
          <button
            type="button"
            className="recovery-copy-btn"
            onClick={() => void copyPhrase(phase.mnemonic)}
          >
            {copyState === "copied"
              ? "Copied ✓"
              : copyState === "failed"
                ? "Couldn't copy"
                : "Copy phrase"}
          </button>
          <button
            type="button"
            className="recovery-copy-btn"
            onClick={() => downloadMnemonic(phase.mnemonic)}
          >
            Download .txt
          </button>
          <button
            type="button"
            className="recovery-primary-btn"
            onClick={() => navigate("/organization/home", { replace: true })}
          >
            I&apos;ve saved it — continue
          </button>
        </div>
      </div>
    </div>
  );
}
