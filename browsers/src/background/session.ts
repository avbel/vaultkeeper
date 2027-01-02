import type { PopupStatus } from "../shared/popup.ts";
import type { RequestMap, RequestType, Theme } from "../shared/protocol.ts";
import { SAFARI_EXTENSION_RESTARTED } from "../shared/ids.ts";
import { NativeError, type NativeClient } from "./native.ts";
import { exportPublicKey, fingerprint, fromBase64, signProof, toBase64 } from "./pairing.ts";

export interface RequestOptions {
  /** False for a request nobody asked for: connecting may start the app or ask to pair. */
  reconnect?: boolean;
}

export interface SessionDeps {
  native: NativeClient;
  keys(): Promise<CryptoKeyPair>;
  resetKeys(): Promise<void>;
  caller: string;
  extensionVersion: string;
  onChange(status: PopupStatus): void;
}

/**
 * Safari may end the app extension between two messages, and its socket with it. It says so
 * without passing the request on, so sending it again cannot run it twice.
 */
function isExtensionRestart(error: unknown): boolean {
  return (
    error instanceof NativeError &&
    error.code === "unavailable" &&
    error.reason === SAFARI_EXTENSION_RESTARTED
  );
}

export const RESTART_WAIT_MS = 1_000;

const INITIAL: PopupStatus = {
  phase: "idle",
  state: null,
  theme: "system",
  fingerprint: null,
  reason: null,
};

export class Session {
  #status: PopupStatus = INITIAL;
  #handshake: Promise<void> | null = null;
  readonly #deps: SessionDeps;

  constructor(deps: SessionDeps) {
    this.#deps = deps;
    deps.native.onEvent((event) => {
      if (event.event === "state") {
        this.#set({ state: event.state, theme: event.theme });
      } else if (event.event === "unavailable") {
        this.#set({ phase: "unavailable", state: null, reason: event.reason });
      }
    });
  }

  get status(): PopupStatus {
    return this.#status;
  }

  get theme(): Theme {
    return this.#status.theme;
  }

  /** Connects and pairs when needed. Safe to call from every user action. */
  ensureReady(): Promise<void> {
    if (this.#status.phase === "ready" && this.#deps.native.connected) {
      return Promise.resolve();
    }
    this.#handshake ??= this.#connect().finally(() => {
      this.#handshake = null;
    });
    return this.#handshake;
  }

  /** Resolves once a handshake that is already running has finished, successfully or not. */
  async settled(): Promise<void> {
    await this.#handshake?.catch(() => undefined);
  }

  /**
   * Drops the connection and the stored key, then pairs again with a new one. Returns once the
   * reset is done; the handshake runs on in the background because pairing waits for the user.
   */
  async resetPairing(): Promise<void> {
    this.#deps.native.disconnect();
    await this.#handshake?.catch(() => undefined);
    await this.#deps.resetKeys();
    this.#set({ phase: "idle", state: null, fingerprint: null, reason: null });
    this.ensureReady().catch(() => undefined);
  }

  async request<T extends RequestType>(
    type: T,
    fields: RequestMap[T]["fields"],
    { reconnect = true }: RequestOptions = {},
  ): Promise<RequestMap[T]["result"]> {
    if (!reconnect) {
      if (this.#status.phase !== "ready" || !this.#deps.native.connected) {
        throw new NativeError("unavailable", "not_connected");
      }
      return this.#deps.native.request(type, fields);
    }
    await this.ensureReady();
    const result = await this.#deps.native.request(type, fields).catch(async (error: unknown) => {
      if (!isExtensionRestart(error)) {
        throw error;
      }
      await this.ensureReady();
      return this.#deps.native.request(type, fields);
    });
    this.#adoptState(type, result);
    return result;
  }

  /** Asks the app for the current vault state, which is the source of truth for the popup. */
  async refresh(): Promise<void> {
    await this.request("status", {});
  }

  // The app tells a client about a state change once: if its reply to `unlock` or `status`
  // already carried the new state, no `state` event follows, so the reply must be applied here.
  #adoptState<T extends RequestType>(type: T, result: RequestMap[T]["result"]): void {
    if (type !== "status" && type !== "unlock") {
      return;
    }
    const { state, theme } = result as { state?: PopupStatus["state"]; theme?: Theme };
    if (state) {
      this.#set(theme ? { state, theme } : { state });
    }
  }

  /** An app extension that an update replaced ends after it says so; the next one can connect. */
  async #connect(): Promise<void> {
    try {
      await this.#runHandshake();
    } catch (error) {
      if (!isExtensionRestart(error)) {
        throw error;
      }
      await new Promise((resolve) => setTimeout(resolve, RESTART_WAIT_MS));
      await this.#runHandshake();
    }
  }

  async #runHandshake(): Promise<void> {
    const { native } = this.#deps;
    this.#set({ phase: "connecting", reason: null });
    try {
      const pair = await this.#deps.keys();
      const publicKey = await exportPublicKey(pair);
      const print = await fingerprint(publicKey);
      this.#set({ fingerprint: print });
      const hello = await native.request("hello", {
        protocol: 2,
        extension_version: this.#deps.extensionVersion,
        public_key: toBase64(publicKey),
      });
      if (!hello.known) {
        this.#set({ phase: "pairing" });
      }
      const signature = await signProof(pair, fromBase64(hello.challenge), this.#deps.caller);
      const proof = await native.request("prove", { signature: toBase64(signature) });
      this.#set({ phase: "ready", state: proof.state, theme: proof.theme, reason: null });
    } catch (error) {
      this.#fail(error);
      throw error;
    }
  }

  #fail(error: unknown): void {
    if (error instanceof NativeError) {
      if (error.code === "unavailable") {
        this.#set({ phase: "unavailable", state: null, reason: error.reason ?? "disconnected" });
      } else if (error.code === "denied" || error.code === "unpaired") {
        this.#deps.native.disconnect();
        this.#set({ phase: "denied", state: null, reason: error.code });
      } else {
        this.#set({ phase: "error", state: null, reason: error.code });
      }
      return;
    }
    this.#set({ phase: "error", state: null, reason: "internal" });
  }

  #set(patch: Partial<PopupStatus>): void {
    this.#status = { ...this.#status, ...patch };
    this.#deps.onChange(this.#status);
  }
}
