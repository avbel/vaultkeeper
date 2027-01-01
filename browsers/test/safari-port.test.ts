import { describe, expect, it } from "vite-plus/test";
import { createSafariPort, type SafariRequest } from "../src/background/safari-port.ts";

function portOver(
  sendNativeMessage: (message: SafariRequest) => Promise<unknown>,
  newSession?: () => string,
) {
  const holdBackground = () => ({ disconnect: () => undefined });
  return createSafariPort({ sendNativeMessage, holdBackground }, newSession);
}

type Call = { message: SafariRequest; resolve(v: unknown): void; reject(e: unknown): void };

function setup() {
  const calls: Call[] = [];
  const port = portOver(
    (message) =>
      new Promise((resolve, reject) => {
        calls.push({ message, resolve, reject });
      }),
    () => "sess-1",
  );
  const frames: unknown[] = [];
  const disconnects: (string | undefined)[] = [];
  port.onMessage.addListener((m) => void frames.push(m));
  port.onDisconnect.addListener((p) => void disconnects.push(p.error?.message));
  return { port, calls, frames, disconnects };
}

const flush = () => new Promise((resolve) => setTimeout(resolve, 0));

describe("createSafariPort", () => {
  it("tags the first message open and later ones not, in call order, without awaiting replies", () => {
    const { port, calls } = setup();
    port.postMessage({ id: 1 });
    port.postMessage({ id: 2 });
    port.postMessage({ id: 3 });
    expect(calls.map((c) => c.message)).toEqual([
      { session: "sess-1", open: true, body: { id: 1 } },
      { session: "sess-1", open: false, body: { id: 2 } },
      { session: "sess-1", open: false, body: { id: 3 } },
    ]);
  });

  it("uses a random uuid session by default", () => {
    const sent: SafariRequest[] = [];
    const a = portOver((m) => (sent.push(m), new Promise(() => undefined)));
    const b = portOver((m) => (sent.push(m), new Promise(() => undefined)));
    a.postMessage({});
    b.postMessage({});
    expect(sent[0]!.session).toMatch(/^[0-9a-f-]{36}$/);
    expect(sent[0]!.session).not.toBe(sent[1]!.session);
  });

  it("delivers every frame of a reply to listeners in order", async () => {
    const { port, calls, frames } = setup();
    port.postMessage({ id: 1 });
    calls[0]!.resolve({ frames: [{ id: 1, ok: true }, { event: "locked" }] });
    await flush();
    expect(frames).toEqual([{ id: 1, ok: true }, { event: "locked" }]);
  });

  it("delivers frames then disconnects once with the reason on closed", async () => {
    const { port, calls, frames, disconnects } = setup();
    port.postMessage({ id: 1 });
    port.postMessage({ id: 2 });
    calls[0]!.resolve({ closed: "daemon_gone", frames: [{ event: "unavailable" }] });
    await flush();
    calls[1]!.resolve({ closed: "daemon_gone" });
    await flush();
    expect(frames).toEqual([{ event: "unavailable" }]);
    expect(disconnects).toEqual(["daemon_gone"]);
    expect(port.error).toEqual({ message: "daemon_gone" });
  });

  it("accepts closed without frames", async () => {
    const { port, calls, disconnects } = setup();
    port.postMessage({});
    calls[0]!.resolve({ closed: "unknown_session" });
    await flush();
    expect(disconnects).toEqual(["unknown_session"]);
  });

  it("disconnects with the error text when the send rejects", async () => {
    const { port, calls, disconnects } = setup();
    port.postMessage({});
    calls[0]!.reject(new Error("no app extension"));
    await flush();
    expect(disconnects).toEqual(["no app extension"]);
  });

  it("stringifies non-Error rejections", async () => {
    const { port, calls, disconnects } = setup();
    port.postMessage({});
    calls[0]!.reject("boom");
    await flush();
    expect(disconnects).toEqual(["boom"]);
  });

  it("treats a synchronous throw from sendNativeMessage as a failed send", async () => {
    const port = portOver(() => {
      throw new Error("sync fail");
    });
    const disconnects: (string | undefined)[] = [];
    port.onDisconnect.addListener((p) => void disconnects.push(p.error?.message));
    port.postMessage({});
    await flush();
    expect(disconnects).toEqual(["sync fail"]);
  });

  it.each([
    ["undefined", undefined],
    ["null", null],
    ["a string", "ok"],
    ["an array", []],
    ["an empty object", {}],
    ["frames not an array", { frames: {} }],
    ["closed not a string", { closed: 1, frames: [] }],
    ["closed null", { closed: null }],
  ])("reports bad_reply for %s and delivers nothing", async (_name, reply) => {
    const { port, calls, frames, disconnects } = setup();
    port.postMessage({});
    calls[0]!.resolve(reply);
    await flush();
    expect(frames).toEqual([]);
    expect(disconnects).toEqual(["bad_reply"]);
  });

  it("fires onDisconnect only once across failures", async () => {
    const { port, calls, disconnects } = setup();
    port.postMessage({});
    port.postMessage({});
    calls[0]!.reject(new Error("first"));
    calls[1]!.resolve("junk");
    await flush();
    expect(disconnects).toEqual(["first"]);
  });

  it("sends close, ignores its outcome, and stays silent on disconnect()", async () => {
    const { port, calls, frames, disconnects } = setup();
    port.postMessage({ id: 1 });
    port.disconnect();
    port.disconnect();
    expect(calls.map((c) => c.message)).toEqual([
      { session: "sess-1", open: true, body: { id: 1 } },
      { session: "sess-1", close: true },
    ]);
    calls[1]!.reject(new Error("ignored"));
    calls[0]!.resolve({ frames: [{ id: 1, ok: true }], closed: "late" });
    await flush();
    expect(frames).toEqual([]);
    expect(disconnects).toEqual([]);
  });

  it("does not throw when the close send throws synchronously", () => {
    const port = portOver(() => {
      throw new Error("gone");
    });
    expect(() => port.disconnect()).not.toThrow();
  });

  it("rejects posts after the port closed", async () => {
    const { port, calls } = setup();
    port.postMessage({});
    calls[0]!.resolve({ closed: "bye" });
    await flush();
    expect(() => port.postMessage({})).toThrow("port disconnected");
  });
});
