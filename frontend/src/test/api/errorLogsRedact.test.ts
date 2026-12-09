import { describe, expect, it } from "vitest";
import { redactUrl } from "../../api/errorLogs";

describe("redactUrl", () => {
  it("drops query values and the fragment, keeping parameter names", () => {
    expect(
      redactUrl("https://app.test/reset-password?token=abc123&x=1#frag")
    ).toBe("https://app.test/reset-password?token&x");
    expect(redactUrl("/api/chat/channels/7/join?t=secret")).toBe(
      "/api/chat/channels/7/join?t"
    );
  });

  it("replaces a token carried in the path", () => {
    expect(redactUrl("https://app.test/m/tok_en-123")).toBe(
      "https://app.test/m/[REDACTED]"
    );
    expect(redactUrl("/api/secure-messages/abc")).toBe(
      "/api/secure-messages/[REDACTED]"
    );
    expect(redactUrl("/api/emails/secure/abc?x=1")).toBe(
      "/api/emails/secure/[REDACTED]?x"
    );
  });

  it("leaves an ordinary path alone", () => {
    expect(redactUrl("/api/emails/42")).toBe("/api/emails/42");
  });
});
