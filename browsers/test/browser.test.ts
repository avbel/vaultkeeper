import { describe, expect, it } from "vite-plus/test";
import { messageTarget } from "../src/shared/browser.ts";

describe("messageTarget", () => {
  it("names only the document in Safari, which refuses both ids", () => {
    expect(messageTarget(true, 0, "doc")).toEqual({ documentId: "doc" });
  });

  it("names both elsewhere", () => {
    expect(messageTarget(false, 3, "doc")).toEqual({ frameId: 3, documentId: "doc" });
  });

  it("falls back to the frame when the browser gave no document id", () => {
    expect(messageTarget(true, 3)).toEqual({ frameId: 3 });
    expect(messageTarget(false, 3)).toEqual({ frameId: 3 });
  });
});
