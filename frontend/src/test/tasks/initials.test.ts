import { describe, expect, it } from "vitest";
import { initialsOf } from "../../tasks/initials";

describe("initialsOf", () => {
  it("uses the first letters of the first and last name", () => {
    expect(
      initialsOf(
        { first_name: "mahesh", last_name: "Gunturi", username: "mg" },
        "x@test.local"
      )
    ).toBe("MG");
  });

  it("uses whichever name part exists", () => {
    expect(
      initialsOf({ first_name: "Ann", last_name: null, username: null }, "a@t")
    ).toBe("A");
  });

  it("falls back to the username's or address's parts", () => {
    expect(
      initialsOf(
        { first_name: null, last_name: null, username: null },
        "jane.doe@x.io"
      )
    ).toBe("JD");
    expect(initialsOf(undefined, "maheshiv90@proton.me")).toBe("M");
    expect(
      initialsOf(
        { first_name: " ", last_name: "", username: "bo smith" },
        "b@x"
      )
    ).toBe("BS");
  });
});
