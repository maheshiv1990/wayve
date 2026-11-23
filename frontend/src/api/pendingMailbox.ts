import { apiFetch } from "./client";

// A finished Gmail/Outlook consent is parked server-side until the signed-in
// user who started the connect confirms it (backend `email::pending_grant`).
// The OAuth `state` proves who started a connect, not who approved it, so this
// confirmation is what stops a forwarded consent link from attaching someone
// else's mailbox.

export interface PendingMailbox {
  email: string;
  provider: string;
}

const path = (id: string) =>
  `/api/email-providers/pending/${encodeURIComponent(id)}`;

// 403/404 come back as JSON with a readable `message`; other failures already
// throw with the body's message from apiFetch.
async function ensureOk(res: Response): Promise<Response> {
  if (res.ok) return res;
  let message = "Couldn't connect the mailbox. Please try again.";
  try {
    const data = (await res.json()) as { message?: string };
    if (data?.message) message = data.message;
  } catch {
    // keep the generic message
  }
  throw new Error(message);
}

export async function getPendingMailbox(id: string): Promise<PendingMailbox> {
  const res = await apiFetch(path(id), {
    preserve403: true,
    preserve404: true,
  });
  return (await (await ensureOk(res)).json()) as PendingMailbox;
}

export async function confirmPendingMailbox(id: string): Promise<void> {
  const res = await apiFetch(`${path(id)}/confirm`, {
    method: "POST",
    preserve403: true,
    preserve404: true,
  });
  await ensureOk(res);
}

// Declining is best-effort: an unconfirmed grant expires on its own.
export async function cancelPendingMailbox(id: string): Promise<void> {
  try {
    await apiFetch(path(id), {
      method: "DELETE",
      preserve403: true,
      preserve404: true,
    });
  } catch {
    // ignore
  }
}

export function providerLabel(provider: string): string {
  if (provider === "google") return "Gmail";
  if (provider === "microsoft") return "Outlook";
  return provider;
}
