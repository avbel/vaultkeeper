import { afterEach, beforeEach, describe, expect, it, vi } from "vite-plus/test";
import { createSafariPort, HOLD_RENEW_MS } from "../src/background/safari-port.ts";

const WEBKIT_PORT_ACTIVITY_MS = 120_000;

/** Leaves every request waiting until `answer` is called, and counts the ports held open. */
function slowSafari() {
  const waiting: ((reply: unknown) => void)[] = [];
  const counts = { open: 0, opened: 0, leastOpen: Number.POSITIVE_INFINITY };
  const host = {
    sendNativeMessage: () => new Promise((resolve) => waiting.push(resolve)),
    holdBackground: () => {
      counts.open += 1;
      counts.opened += 1;
      return {
        disconnect: () => {
          counts.open -= 1;
          counts.leastOpen = Math.min(counts.leastOpen, counts.open);
        },
      };
    },
  };
  return { host, counts, answer: () => waiting.shift()?.({ frames: [] }) };
}

describe("Safari background hold", () => {
  beforeEach(() => void vi.useFakeTimers());
  afterEach(() => void vi.useRealTimers());

  it("holds a fresh native port for as long as a request waits, without a gap", async () => {
    const { host, counts, answer } = slowSafari();
    createSafariPort(host).postMessage({ id: 1 });
    expect(counts.open).toBe(1);

    await vi.advanceTimersByTimeAsync(WEBKIT_PORT_ACTIVITY_MS);
    expect(counts).toEqual({ open: 1, opened: 3, leastOpen: 1 });

    answer();
    await vi.advanceTimersByTimeAsync(HOLD_RENEW_MS * 2);
    expect(counts).toMatchObject({ open: 0, opened: 3 });
  });

  it("lets go only after the last of several requests, and holds again for the next", async () => {
    const { host, counts, answer } = slowSafari();
    const port = createSafariPort(host);
    port.postMessage({ id: 1 });
    port.postMessage({ id: 2 });
    expect(counts.opened).toBe(1);
    answer();
    await vi.advanceTimersByTimeAsync(0);
    expect(counts.open).toBe(1);
    answer();
    await vi.advanceTimersByTimeAsync(0);
    expect(counts.open).toBe(0);
    port.postMessage({ id: 3 });
    expect(counts.open).toBe(1);
  });

  it("lets go when the port is disconnected", () => {
    const { host, counts } = slowSafari();
    const port = createSafariPort(host);
    port.postMessage({ id: 1 });
    port.disconnect();
    expect(counts.open).toBe(0);
  });
});
