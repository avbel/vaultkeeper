import { describe, expect, it } from "vite-plus/test";

import { unavailableMessage } from "../src/ui/unavailable.ts";

describe("unavailableMessage", () => {
  it("points a Chromium browser at the unverified-browsers setting", () => {
    expect(unavailableMessage("unverified_parent", false)?.hint).toContain(
      "Allow unverified browsers",
    );
  });

  it("never sends Firefox to a setting that cannot admit it", () => {
    const message = unavailableMessage("unverified_parent", true);
    expect(message?.text).toBe("Vaultkeeper could not verify this browser.");
    expect(message?.hint).not.toContain("unverified");
  });

  it("keeps the other reasons and knows nothing of unknown ones", () => {
    expect(unavailableMessage("busy", true)?.text).toBe(
      "Vaultkeeper has too many browser connections.",
    );
    expect(unavailableMessage("something_new", false)).toBeUndefined();
  });
});
