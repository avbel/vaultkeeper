import { describe, expect, it, vi } from "vite-plus/test";
import { NativeClient } from "../src/background/native.ts";
import { getOrCreateKeyPair, resetKeyPairCache } from "../src/background/pairing.ts";
import { createSafariPort, type SafariRequest } from "../src/background/safari-port.ts";
import { RESTART_WAIT_MS, Session } from "../src/background/session.ts";

type Body = { id: number; type: string };

/** Plays the app extension: it knows only the sessions opened since its last start. */
function fakeAppExtension(statusReply: (body: Body) => unknown) {
  const known = new Set<string>();
  const served: string[] = [];
  const answer = (body: Body): unknown => {
    served.push(body.type);
    if (body.type === "hello") {
      const challenge = btoa("x".repeat(32));
      return { frames: [{ id: body.id, ok: true, result: { challenge, known: true } }] };
    }
    if (body.type === "prove") {
      const result = { state: "unlocked", theme: "dark", fingerprint: "x" };
      return { frames: [{ id: body.id, ok: true, result }] };
    }
    return statusReply(body);
  };
  const send = async (message: SafariRequest): Promise<unknown> => {
    if ("close" in message) {
      return { frames: [] };
    }
    if (message.open) {
      known.add(message.session);
    }
    return known.has(message.session)
      ? answer(message.body as Body)
      : { closed: "extension_restarted" };
  };
  return { send, served, restart: () => known.clear() };
}

function sessionOver(send: (message: SafariRequest) => Promise<unknown>): Session {
  resetKeyPairCache();
  const store = {
    load: async () => undefined,
    save: async () => undefined,
    clear: async () => undefined,
  };
  return new Session({
    native: new NativeClient({
      connectNative: () =>
        createSafariPort({ sendNativeMessage: send, holdBackground: () => ({ disconnect() {} }) }),
    }),
    keys: () => getOrCreateKeyPair(store),
    resetKeys: async () => undefined,
    caller: "org.vaultkeeper.safari",
    extensionVersion: "0.1.0",
    onChange: () => undefined,
  });
}

const LOCKED = (body: Body) => ({
  frames: [{ id: body.id, ok: true, result: { state: "locked", theme: "dark" } }],
});

describe("Session over the Safari app extension", () => {
  it("connects again and repeats a request the restarted extension never took", async () => {
    const extension = fakeAppExtension(LOCKED);
    const session = sessionOver(extension.send);
    await session.ensureReady();
    extension.restart();

    await expect(session.request("status", {})).resolves.toMatchObject({ state: "locked" });
    expect(extension.served).toEqual(["hello", "prove", "hello", "prove", "status"]);
    expect(session.status).toMatchObject({ phase: "ready", state: "locked" });
  });

  it("connects again after an update replaced the app extension", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      const extension = fakeAppExtension(LOCKED);
      let updated = false;
      const session = sessionOver(async (message) =>
        updated ? extension.send(message) : { closed: "extension_restarted" },
      );
      const ready = session.ensureReady();
      await vi.waitFor(() => expect(session.status.phase).toBe("unavailable"));
      updated = true;
      await vi.advanceTimersByTimeAsync(RESTART_WAIT_MS);
      await ready;
      expect(session.status.phase).toBe("ready");
      expect(extension.served).toEqual(["hello", "prove"]);
    } finally {
      vi.useRealTimers();
    }
  });

  it("never connects for a request nobody asked for", async () => {
    const extension = fakeAppExtension(LOCKED);
    const session = sessionOver(extension.send);
    const quiet = () => session.request("status", {}, { reconnect: false });
    await expect(quiet()).rejects.toMatchObject({ code: "unavailable" });
    expect(extension.served).toEqual([]);

    await session.ensureReady();
    extension.restart();
    await expect(quiet()).rejects.toMatchObject({ code: "unavailable" });
    await expect(quiet()).rejects.toMatchObject({ code: "unavailable" });
    expect(extension.served).toEqual(["hello", "prove"]);
  });

  it("lets a request the daemon has finish before it repeats one it never got", async () => {
    let finishFirst: (() => void) | undefined;
    const extension = fakeAppExtension((body) =>
      finishFirst
        ? LOCKED(body)
        : new Promise((resolve) => {
            finishFirst = () => resolve(LOCKED(body));
          }),
    );
    const session = sessionOver(extension.send);
    await session.ensureReady();
    const first = session.request("status", {});
    await new Promise((resolve) => setTimeout(resolve, 0));
    extension.restart();
    const second = session.request("status", {});
    await new Promise((resolve) => setTimeout(resolve, 0));
    finishFirst?.();

    await expect(first).resolves.toMatchObject({ state: "locked" });
    await expect(second).resolves.toMatchObject({ state: "locked" });
    expect(extension.served).toEqual(["hello", "prove", "status", "hello", "prove", "status"]);
  });

  it("does not repeat a request the daemon may have seen", async () => {
    const extension = fakeAppExtension(() => ({ closed: "disconnected" }));
    const session = sessionOver(extension.send);

    await expect(session.request("status", {})).rejects.toMatchObject({
      code: "unavailable",
      reason: "disconnected",
    });
    expect(extension.served).toEqual(["hello", "prove", "status"]);
  });
});
