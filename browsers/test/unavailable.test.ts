import { describe, expect, it } from "vite-plus/test";

import { unavailableMessage } from "../src/ui/unavailable.ts";

describe("unavailableMessage", () => {
  it("points an unverified browser, Chromium or Firefox based, at the unverified-browsers setting", () => {
    const message = unavailableMessage("unverified_parent");
    expect(message?.text).toBe("Vaultkeeper could not verify this browser.");
    expect(message?.hint).toContain("Allow unverified browsers");
  });

  it("keeps the other reasons and knows nothing of unknown ones", () => {
    expect(unavailableMessage("busy")?.text).toBe("Vaultkeeper has too many browser connections.");
    expect(unavailableMessage("something_new")).toBeUndefined();
    expect(unavailableMessage("toString")).toBeUndefined();
    expect(unavailableMessage("__proto__")).toBeUndefined();
  });
});
