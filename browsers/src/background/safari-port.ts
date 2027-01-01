import { SAFARI_EXTENSION_RESTARTED } from "../shared/ids.ts";
import type { PortLike } from "./native.ts";

export type SafariRequest =
  | { session: string; open: boolean; body: unknown }
  | { session: string; close: true };

export interface SafariHost {
  sendNativeMessage(message: SafariRequest): Promise<unknown>;
  /** Opens a native port that carries nothing; holding it keeps the background loaded. */
  holdBackground(): { disconnect(): void };
}

type Reply = { frames: unknown[]; closed?: string };

/**
 * Safari unloads an idle background after 30 s and does not count a native message that still
 * waits for its reply (measured on Safari 27.3.1), so the reply would be lost. It does spare a
 * background with a native port opened or used in the last 2 minutes (WebKit's
 * `unloadBackgroundContentIfPossible`), so one is held, and renewed well within that.
 */
export const HOLD_RENEW_MS = 60_000;

function parseReply(value: unknown): Reply | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return null;
  }
  const { frames, closed } = value as { frames?: unknown; closed?: unknown };
  if (closed !== undefined && typeof closed !== "string") {
    return null;
  }
  if (frames !== undefined && !Array.isArray(frames)) {
    return null;
  }
  if (closed === undefined && frames === undefined) {
    return null;
  }
  return { frames: frames ?? [], ...(closed === undefined ? {} : { closed }) };
}

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/**
 * Safari only offers one message and one reply per runtime.sendNativeMessage call, so a port is
 * emulated: every request carries the port's session, and event frames ride on later replies.
 */
export function createSafariPort(
  host: SafariHost,
  newSession: () => string = () => crypto.randomUUID(),
): PortLike {
  const session = newSession();
  const messageListeners: ((message: unknown) => void)[] = [];
  const disconnectListeners: ((port: PortLike) => void)[] = [];
  let opened = false;
  let finished = false;
  let waiting = 0;
  let restarted = false;
  let hold: { disconnect(): void } | undefined;
  let renewal: ReturnType<typeof setInterval> | undefined;

  const port: PortLike = {
    error: null,
    onMessage: {
      addListener: (listener) => void messageListeners.push(listener),
    },
    onDisconnect: {
      addListener: (listener) => void disconnectListeners.push(listener),
    },
    postMessage(body) {
      if (finished) {
        throw new Error("port disconnected");
      }
      const open = !opened;
      opened = true;
      waiting += 1;
      if (waiting === 1) {
        renewHold();
        renewal = setInterval(renewHold, HOLD_RENEW_MS);
      }
      void deliver({ session, open, body }).then(() => {
        waiting -= 1;
        if (waiting === 0) {
          if (restarted) {
            fail(SAFARI_EXTENSION_RESTARTED);
          }
          releaseHold();
        }
      });
    },
    disconnect() {
      if (finished) {
        return;
      }
      finish();
      try {
        host.sendNativeMessage({ session, close: true }).catch(() => undefined);
      } catch {
        // The app extension may already be gone; closing is best effort.
      }
    },
  };

  async function deliver(message: SafariRequest): Promise<void> {
    try {
      handleReply(await host.sendNativeMessage(message));
    } catch (error) {
      fail(errorText(error));
    }
  }

  /** The new port opens before the old one closes, so there is no moment without one. */
  function renewHold(): void {
    const previous = hold;
    hold = host.holdBackground();
    previous?.disconnect();
  }

  function releaseHold(): void {
    clearInterval(renewal);
    hold?.disconnect();
    hold = undefined;
  }

  function finish(): void {
    finished = true;
    releaseHold();
  }

  function fail(message: string): void {
    if (finished) {
      return;
    }
    finish();
    port.error = { message };
    for (const listener of disconnectListeners) {
      listener(port);
    }
  }

  function handleReply(value: unknown): void {
    if (finished) {
      return;
    }
    const reply = parseReply(value);
    if (!reply) {
      fail("bad_reply");
      return;
    }
    for (const frame of reply.frames) {
      if (finished) {
        return;
      }
      for (const listener of messageListeners) {
        listener(frame);
      }
    }
    if (reply.closed === SAFARI_EXTENSION_RESTARTED) {
      // Failing the port fails every request with a reason that means "send again", so those the
      // daemon may already have are answered first.
      restarted = true;
      return;
    }
    if (reply.closed !== undefined) {
      fail(reply.closed);
    }
  }

  return port;
}
