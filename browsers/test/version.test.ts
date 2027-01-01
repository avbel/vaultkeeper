import { readFileSync } from "node:fs";
import { describe, expect, it } from "vite-plus/test";
import { entriesFor, mergeManifest, selectTargets, workspaceVersion } from "../scripts/build.mjs";

describe("workspaceVersion", () => {
  it("reads [workspace.package] and ignores versions in other sections", () => {
    const toml = [
      "[workspace]",
      'members = ["app"]',
      "",
      "[workspace.package]",
      'version = "1.2.3"',
      'edition = "2024"',
      "",
      "[workspace.dependencies]",
      'serde = { version = "1.0.0" }',
    ].join("\n");
    expect(workspaceVersion(toml)).toBe("1.2.3");
  });

  it("fails without a workspace version", () => {
    expect(() => workspaceVersion('[package]\nversion = "1.0.0"\n')).toThrow(/workspace\.package/);
  });

  it("finds the repository's version", () => {
    expect(workspaceVersion(readFileSync("../Cargo.toml", "utf8"))).toMatch(/^\d+\.\d+\.\d+$/);
  });
});

it("the manifest takes the workspace version", () => {
  expect(mergeManifest({ name: "x" }, { key: "k" }, "1.2.3")).toEqual({
    name: "x",
    key: "k",
    version: "1.2.3",
  });
});

describe("build targets", () => {
  it("builds chrome and firefox unless targets are named", () => {
    expect(selectTargets([])).toEqual(["chrome", "firefox"]);
    expect(selectTargets(["safari"])).toEqual(["safari"]);
    expect(() => selectTargets(["edge"])).toThrow(/unknown target edge/);
  });

  it("leaves the passkey scripts out of safari only", () => {
    const files = (target: string) => entriesFor(target).map((spec) => spec.file);
    expect(files("safari")).not.toContain("passkey-page.js");
    expect(files("safari")).not.toContain("passkey-relay.js");
    expect(files("chrome")).toContain("passkey-page.js");
    expect(files("firefox")).toContain("passkey-relay.js");
  });
});
