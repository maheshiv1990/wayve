import { afterEach, describe, expect, it, vi } from "vitest";
import { confirmPasswordForEnvelope, uploadWrappedKey } from "../../api/recovery";

type Sent = { url: string; method: string; body: Record<string, unknown> };

const envelope = { v: 1 as const, iv: "iv", pub: "pub", ct: "ct" };

function stubServer(putStatus = 204) {
  const sent: Sent[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      const method = (init?.method ?? "GET").toUpperCase();
      sent.push({
        url,
        method,
        body: JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>,
      });
      const isGet = method === "GET";
      const status = isGet ? 200 : putStatus;
      const payload = isGet
        ? { ...envelope, updated_at: "2026-01-01T00:00:00Z" }
        : { message: "Enter your current password to change your recovery key." };
      return {
        ok: status < 400,
        status,
        json: async () => payload,
        text: async () => JSON.stringify(payload),
        clone() {
          return this;
        },
      } as unknown as Response;
    })
  );
  return sent;
}

describe("recovery envelope re-authentication", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("checks the password by re-sending the envelope already on file", async () => {
    const sent = stubServer();
    await confirmPasswordForEnvelope({ current_password: "pw" });

    const put = sent.find((s) => s.method === "PUT");
    expect(put?.url).toMatch(/\/api\/me\/wrapped-key$/);
    expect(put?.body).toEqual({ ...envelope, current_password: "pw" });
  });

  it("rejects with the server's message on a wrong password", async () => {
    stubServer(401);
    await expect(
      confirmPasswordForEnvelope({ current_password: "wrong" })
    ).rejects.toThrow("Enter your current password to change your recovery key.");
  });

  it("sends no credential fields for a first envelope", async () => {
    const sent = stubServer();
    await uploadWrappedKey(envelope);
    expect(sent[0].body).toEqual(envelope);
  });
});
