import { describe, expect, it } from "vitest";
import {
  MIN_PASSWORD_LENGTH,
  PASSWORD_LENGTH_MESSAGE,
  passwordTooShort,
} from "../../auth/passwordPolicy";

describe("password policy", () => {
  it("requires at least 12 characters", () => {
    expect(MIN_PASSWORD_LENGTH).toBe(12);
    expect(passwordTooShort("")).toBe(true);
    expect(passwordTooShort("abcdefghijk")).toBe(true); // 11
    expect(passwordTooShort("abcdefghijkl")).toBe(false); // 12
    expect(PASSWORD_LENGTH_MESSAGE).toBe(
      "Password must be at least 12 characters"
    );
  });

  // Matches the server's chars().count(): a surrogate-pair emoji is one
  // character, not two UTF-16 units.
  it("counts characters, not UTF-16 units", () => {
    expect(passwordTooShort("🔑".repeat(11))).toBe(true); // .length is 22
    expect(passwordTooShort("🔑".repeat(12))).toBe(false);
  });
});
