// "Hide" status: you can pick it, and others see no status at all.
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, render } from "@testing-library/react";
import PresenceDot from "../../chat/components/PresenceDot";
import { STATUS_OPTIONS, statusLabel } from "../../chat/myStatus";

afterEach(cleanup);

describe("Hide status", () => {
  it("is offered in the status picker", () => {
    expect(STATUS_OPTIONS.map((o) => o.value)).toContain("hidden");
    expect(statusLabel("hidden")).toBe("Hide");
  });

  it("draws no dot for a hidden user, not even offline", () => {
    const { container } = render(
      <PresenceDot
        presence={{ online: false, lastSeen: null, status: "hidden" }}
      />
    );
    expect(container.querySelector(".presence-dot")).toBeNull();
  });

  it("still draws a dot for a visible user", () => {
    const { container } = render(
      <PresenceDot presence={{ online: true, lastSeen: null, status: "away" }} />
    );
    expect(container.querySelector(".presence-dot.away")).not.toBeNull();
  });
});
