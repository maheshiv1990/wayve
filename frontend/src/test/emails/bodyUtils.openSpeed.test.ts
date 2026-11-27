// Opening an email runs every body through decryptWayveBodyIfNeeded. For
// ordinary mail that must not parse the HTML: a full DOMParser pass over a
// 100-200 KB newsletter held each open for 0.7-2 s. A sealed envelope, even
// one wrapped in HTML, must still be found.

import { afterEach, describe, expect, it, vi } from "vitest";
import { decryptWayveBodyIfNeeded } from "../../emails/bodyUtils";

const newsletter =
  "<html><body>" +
  "<table><tr><td><p>Big sale <b>today</b><br>only</p></td></tr></table>".repeat(
    2000
  ) +
  "</body></html>";

describe("decryptWayveBodyIfNeeded on open", () => {
  afterEach(() => vi.restoreAllMocks());

  it("returns ordinary HTML mail unchanged without parsing it", async () => {
    const parse = vi.spyOn(DOMParser.prototype, "parseFromString");

    await expect(decryptWayveBodyIfNeeded(newsletter, 7)).resolves.toBe(
      newsletter
    );
    expect(parse).not.toHaveBeenCalled();
  });

  it("returns plain-text mail unchanged", async () => {
    await expect(decryptWayveBodyIfNeeded("Hi,\n\nSee you soon.", 7)).resolves.toBe(
      "Hi,\n\nSee you soon."
    );
  });

  it("still looks inside HTML that wraps a sealed envelope", async () => {
    const parse = vi.spyOn(DOMParser.prototype, "parseFromString");
    const wrapped =
      '<div>WAYVE_SECURE_V1 {"type":"wayve_encrypted","data":[1],"key":[2],"iv":[3]}</div>';

    // No private key on this test device, so opening it fails; what matters
    // is that it was recognised as sealed instead of shown as ciphertext.
    await expect(decryptWayveBodyIfNeeded(wrapped, 7)).rejects.toBeTruthy();
    expect(parse).toHaveBeenCalled();
  });
});
