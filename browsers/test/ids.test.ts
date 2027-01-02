import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { createHash } from "node:crypto";
import { describe, expect, it } from "vite-plus/test";
import {
  CHROME_EXTENSION_ID,
  FIREFOX_EXTENSION_ID,
  SAFARI_CALLER,
  SAFARI_EXTENSION_RESTARTED,
} from "../src/shared/ids.ts";

const RUST = resolve(import.meta.dirname, "../../app/src/daemon/browser/ids.rs");

function rustConst(source: string, name: string): string | undefined {
  return new RegExp(`pub const ${name}: &str = "([^"]*)";`).exec(source)?.[1];
}

describe("extension ids", () => {
  const rust = readFileSync(RUST, "utf8");

  it("match the Rust constants", () => {
    expect(rustConst(rust, "CHROME_EXTENSION_ID")).toBe(CHROME_EXTENSION_ID);
    expect(rustConst(rust, "FIREFOX_EXTENSION_ID")).toBe(FIREFOX_EXTENSION_ID);
    expect(rustConst(rust, "SAFARI_CALLER")).toBe(SAFARI_CALLER);
  });

  it("the app, its Safari extension and the scripts agree on their shared names", () => {
    const read = (path: string) =>
      readFileSync(resolve(import.meta.dirname, "../..", path), "utf8");
    const app = read("app/src/os/safari.rs");
    const launcher = read("packaging/macos/safari/AppLauncher.swift");
    const connection = read("packaging/macos/safari/DaemonConnection.swift");
    const handler = read("packaging/macos/safari/SafariWebExtensionHandler.swift");
    const named = (name: string) => new RegExp(`const ${name}: &str = "([^"]*)";`).exec(app)?.[1];
    expect(launcher).toContain(`trayRequest = "${named("LAUNCH_REQUEST")}"`);
    expect(launcher).toContain(`enabledFlag = "${named("ENABLED")}"`);
    expect(launcher).toContain(`"${named("SOCKET")}"`);
    expect(connection).toContain(`appendingPathComponent("${named("SHARED_DIR")}")`);
    expect(connection).toContain(`idleReason = "${SAFARI_EXTENSION_RESTARTED}"`);
    expect(handler).toContain(`"${SAFARI_EXTENSION_RESTARTED}"`);
    expect(read("scripts/bundle-safari-extension.sh")).toContain(
      `${named("EXTENSION_EXE")?.split("/")[1]}`,
    );
  });

  it("chrome id is derived from the manifest key", () => {
    const manifest = JSON.parse(
      readFileSync(resolve(import.meta.dirname, "../manifest.chrome.json"), "utf8"),
    ) as { key: string };
    const hex = createHash("sha256")
      .update(Buffer.from(manifest.key, "base64"))
      .digest("hex")
      .slice(0, 32);
    const id = hex
      .split("")
      .map((c) => String.fromCharCode("a".charCodeAt(0) + parseInt(c, 16)))
      .join("");
    expect(id).toBe(CHROME_EXTENSION_ID);
  });

  it("firefox manifest uses the same gecko id", () => {
    const manifest = JSON.parse(
      readFileSync(resolve(import.meta.dirname, "../manifest.firefox.json"), "utf8"),
    ) as { browser_specific_settings: { gecko: { id: string } } };
    expect(manifest.browser_specific_settings.gecko.id).toBe(FIREFOX_EXTENSION_ID);
  });
});
