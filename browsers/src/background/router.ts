import type {
  CardFillFields,
  FieldLimits,
  FillFields,
  PasskeyOutcome,
  ToBackground,
  ToContent,
} from "../shared/messages.ts";
import { webOrigin, webPath } from "../shared/origin.ts";
import type { RequestMap, RequestType, Theme } from "../shared/protocol.ts";
import { NativeError } from "./native.ts";
import type { RequestOptions } from "./session.ts";

export interface SenderLike {
  id?: string | undefined;
  url?: string | undefined;
  frameId?: number | undefined;
  documentId?: string | undefined;
  tab?:
    | {
        id?: number | undefined;
        url?: string | undefined;
        incognito?: boolean | undefined;
        active?: boolean | undefined;
      }
    | undefined;
}

export interface RouterDeps {
  runtimeId: string;
  getTab(tabId: number): Promise<{ url?: string | undefined }>;
  sendToTab(
    tabId: number,
    message: ToContent,
    frameId: number,
    documentId?: string,
  ): Promise<unknown>;
  /** Injects the content script into frame 0 of a tab that was open before the extension loaded. */
  injectContent(tabId: number): Promise<void>;
  session: {
    request<T extends RequestType>(
      type: T,
      fields: RequestMap[T]["fields"],
      options?: RequestOptions,
    ): Promise<RequestMap[T]["result"]>;
    readonly theme: Theme;
    readonly status: { phase: string; state?: string | null };
    /** Connects and pairs when needed. */
    ensureReady(): Promise<void>;
    /** Resolves when a handshake that is already running is done. */
    settled(): Promise<void>;
  };
}

interface VerifiedSender {
  tabId: number;
  frameId: number;
  documentId?: string;
  origin: string;
  path: string;
  incognito: boolean;
  active: boolean;
}

const MAX_NONCE = 128;
const MAX_FIELD_LENGTH = 4096;
/** Leaves headroom under the native host's 64 KiB frame limit for the request envelope and origin. */
const MAX_PASSKEY_OPTIONS_BYTES = 49_152;
const UTF8 = new TextEncoder();
/** How long an automatic fill waits for a handshake that the browser start is still running. */
const HANDSHAKE_WAIT_MS = 3000;
const NO_RECEIVER = /receiving end does not exist|could not establish connection/i;

export type BeginFillResult = { reached: true; found: boolean } | { reached: false };

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

// An older content script replies nothing; treat that as "found" so the popup closes as before.
function toBeginFillResult(reply: unknown): BeginFillResult {
  const found = (reply as { found?: unknown } | null | undefined)?.found;
  return { reached: true, found: found !== false };
}

export function createRouter(deps: RouterDeps) {
  const inFlight = new Set<Promise<void>>();
  /** Passkey requests waiting for the app, by `passkeyKey`. */
  const passkeysInFlight = new Set<string>();

  function verify(sender: SenderLike): VerifiedSender | null {
    if (sender.id !== deps.runtimeId || !sender.tab || sender.tab.id === undefined) {
      return null;
    }
    const frameOrigin = webOrigin(sender.url);
    const tabOrigin = webOrigin(sender.tab.url);
    if (frameOrigin === null || frameOrigin !== tabOrigin || !sender.url) {
      return null;
    }
    const verified: VerifiedSender = {
      tabId: sender.tab.id,
      frameId: sender.frameId ?? 0,
      origin: frameOrigin,
      path: webPath(sender.url),
      incognito: sender.tab.incognito === true,
      active: sender.tab.active === true,
    };
    if (typeof sender.documentId === "string" && sender.documentId.length > 0) {
      verified.documentId = sender.documentId;
    }
    return verified;
  }

  async function runFill(
    from: VerifiedSender,
    message: Extract<ToBackground, { kind: "fill_request" }>,
  ): Promise<void> {
    const reply = await fillReply(from, message);
    if (reply) {
      await deps.sendToTab(from.tabId, reply, from.frameId, from.documentId).catch(() => undefined);
    }
  }

  async function fillReply(
    from: VerifiedSender,
    message: Extract<ToBackground, { kind: "fill_request" }>,
  ): Promise<ToContent | null> {
    const { nonce } = message;
    if (message.auto && deps.session.status.phase === "connecting") {
      await waitForHandshake();
    }
    if (message.auto && (message.choose || !autoAllowed(from))) {
      return autoRefused(nonce);
    }
    try {
      const result = await deps.session.request(
        "fill",
        {
          origin: from.origin,
          path: from.path,
          choose: message.choose,
          auto: message.auto,
          fields: message.fields,
        },
        { reconnect: !message.auto },
      );
      const tab = await deps.getTab(from.tabId);
      if (webOrigin(tab.url) !== from.origin) {
        return null;
      }
      return {
        kind: "fill_result",
        nonce,
        username: result.username,
        password: result.password,
        theme: deps.session.theme,
      };
    } catch (error) {
      if (message.auto) {
        return autoRefused(nonce);
      }
      const code = error instanceof NativeError ? error.code : "internal";
      return { kind: "fill_error", nonce, code, theme: deps.session.theme };
    }
  }

  async function waitForHandshake(handshake = deps.session.settled()): Promise<void> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<void>((resolve) => {
      timer = setTimeout(resolve, HANDSHAKE_WAIT_MS);
    });
    await Promise.race([handshake.catch(() => undefined), timeout]);
    clearTimeout(timer);
  }

  // A fill nobody asked for must not start the app or the native host: it goes only over a
  // connection that is already up and unlocked, from the top frame of an encrypted page.
  function autoAllowed(from: VerifiedSender): boolean {
    const { phase, state } = deps.session.status;
    return (
      from.frameId === 0 &&
      from.origin.startsWith("https://") &&
      phase === "ready" &&
      state === "unlocked"
    );
  }

  // The content script only needs to drop its pending request; whatever the reason, no toast.
  function autoRefused(nonce: string): ToContent {
    return { kind: "fill_error", nonce, code: "no_auto", theme: deps.session.theme };
  }

  async function runCardFill(
    from: VerifiedSender,
    message: Extract<ToBackground, { kind: "card_fill_request" }>,
  ): Promise<void> {
    const { nonce } = message;
    let reply: ToContent;
    try {
      const result = await deps.session.request("fill_card", {
        origin: from.origin,
        path: from.path,
        fields: message.fields,
      });
      reply = {
        kind: "card_fill_result",
        nonce,
        cardholder_name: result.cardholder_name,
        number: result.number,
        exp_month: result.exp_month,
        exp_year: result.exp_year,
        code: result.code,
        theme: deps.session.theme,
      };
    } catch (error) {
      const code = error instanceof NativeError ? error.code : "internal";
      reply = { kind: "card_fill_error", nonce, code, theme: deps.session.theme };
    }
    const tab = await deps.getTab(from.tabId).catch(() => null);
    if (webOrigin(tab?.url) !== from.origin) {
      return;
    }
    await deps.sendToTab(from.tabId, reply, from.frameId, from.documentId).catch(() => undefined);
  }

  async function runSave(
    from: VerifiedSender,
    message: Extract<ToBackground, { kind: "save_candidate" }>,
  ): Promise<void> {
    // A refused pairing must not re-prompt on every form submit.
    if (from.incognito || deps.session.status.phase === "denied") {
      return;
    }
    try {
      await deps.session.request("save_candidate", {
        origin: from.origin,
        path: from.path,
        username: message.username,
        password: message.password,
        kind: message.candidate,
        has_current: message.has_current,
      });
    } catch {
      // D8: the extension gets no outcome for a save candidate.
    }
  }

  async function runGenerate(
    from: VerifiedSender,
    message: Extract<ToBackground, { kind: "generate_request" }>,
  ): Promise<void> {
    const { nonce } = message;
    let reply: ToContent;
    try {
      const result = await deps.session.request("generate_password", {
        origin: from.origin,
        path: from.path,
        limits: message.limits,
      });
      reply = {
        kind: "generate_result",
        nonce,
        password: result.password,
        saves: !from.incognito,
        theme: deps.session.theme,
      };
    } catch (error) {
      const code = error instanceof NativeError ? error.code : "internal";
      reply = { kind: "generate_error", nonce, code, theme: deps.session.theme };
    }
    const tab = await deps.getTab(from.tabId).catch(() => null);
    if (webOrigin(tab?.url) !== from.origin) {
      return;
    }
    await deps.sendToTab(from.tabId, reply, from.frameId, from.documentId).catch(() => undefined);
  }

  async function runPasskey(
    from: VerifiedSender,
    message: Extract<ToBackground, { kind: "passkey_request" }>,
  ): Promise<void> {
    const key = passkeyKey(from, message.nonce);
    let outcome: PasskeyOutcome;
    try {
      outcome = await passkeyOutcome(from, message);
    } finally {
      passkeysInFlight.delete(key);
    }
    const tab = await deps.getTab(from.tabId).catch(() => null);
    if (webOrigin(tab?.url) !== from.origin) {
      return;
    }
    const reply: ToContent = { kind: "passkey_result", nonce: message.nonce, ...outcome };
    await deps.sendToTab(from.tabId, reply, from.frameId, from.documentId).catch(() => undefined);
  }

  // Everything but an explicit refusal goes to the browser's own WebAuthn, so an app that is
  // not running, not paired or locked never stands between the site and the user's other keys.
  async function passkeyOutcome(
    from: VerifiedSender,
    message: Extract<ToBackground, { kind: "passkey_request" }>,
  ): Promise<PasskeyOutcome> {
    if (!passkeyOptionsFit(message.options)) {
      return { outcome: "fallback" };
    }
    // Read afresh after each await: the probe changes it.
    const phase = (): string => deps.session.status.phase;
    if (phase() === "unavailable") {
      // The app may have started since it was last seen; a short probe finds out without holding
      // the site's ceremony up for long.
      await waitForHandshake(deps.session.ensureReady());
      if (phase() !== "ready") {
        return { outcome: "fallback" };
      }
    }
    if (phase() === "denied") {
      return { outcome: "fallback" };
    }
    try {
      const type = message.ceremony === "create" ? "passkey_create" : "passkey_get";
      const result = await deps.session.request(type, {
        origin: from.origin,
        options: message.options,
      });
      return { outcome: "credential", credential: result.credential };
    } catch (error) {
      const code = error instanceof NativeError ? error.code : "internal";
      if (code === "not_allowed" || code === "invalid_state") {
        return { outcome: "error", error: code };
      }
      return { outcome: "fallback" };
    }
  }

  // The app cancels whatever passkey request is open for the origin, so only the frame whose
  // own request is still waiting may cancel: another tab on the same site would abort that one.
  async function cancelPasskey(from: VerifiedSender, nonce: string): Promise<void> {
    if (!passkeysInFlight.has(passkeyKey(from, nonce))) {
      return;
    }
    try {
      await deps.session.request("passkey_cancel", { origin: from.origin });
    } catch {
      // The request it cancels answers on its own.
    }
  }

  function track(work: Promise<void>): void {
    inFlight.add(work);
    void work.finally(() => {
      inFlight.delete(work);
    });
  }

  return {
    /** Resolves as soon as the message is accepted; the flow continues in the background. */
    async handleContentMessage(
      message: unknown,
      sender: SenderLike,
    ): Promise<{ accepted: boolean }> {
      const from = verify(sender);
      const parsed = parseToBackground(message);
      if (!from || !parsed) {
        return { accepted: false };
      }
      switch (parsed.kind) {
        case "fill_request":
          if (!from.active) {
            return { accepted: false };
          }
          track(runFill(from, parsed));
          break;
        case "card_fill_request":
          if (!from.active) {
            return { accepted: false };
          }
          track(runCardFill(from, parsed));
          break;
        case "save_candidate":
          track(runSave(from, parsed));
          break;
        case "generate_request":
          if (!from.active) {
            return { accepted: false };
          }
          track(runGenerate(from, parsed));
          break;
        case "passkey_request":
          if (!from.active) {
            return { accepted: false };
          }
          passkeysInFlight.add(passkeyKey(from, parsed.nonce));
          track(runPasskey(from, parsed));
          break;
        case "passkey_cancel":
          track(cancelPasskey(from, parsed.nonce));
          break;
      }
      return { accepted: true };
    },

    async beginFill(tabId: number, choose: boolean, frameId = 0): Promise<BeginFillResult> {
      return beginInTab(tabId, { kind: "begin_fill", choose }, frameId);
    },

    async beginCardFill(tabId: number, frameId = 0): Promise<BeginFillResult> {
      return beginInTab(tabId, { kind: "begin_card_fill" }, frameId);
    },

    async idle(): Promise<void> {
      await Promise.all(inFlight);
    },
  };

  async function beginInTab(
    tabId: number,
    message: Extract<ToContent, { kind: "begin_fill" | "begin_card_fill" }>,
    frameId: number,
  ): Promise<BeginFillResult> {
    const send = () => deps.sendToTab(tabId, message, frameId);
    try {
      return toBeginFillResult(await send());
    } catch (error) {
      // Only a missing receiver justifies injecting; any other failure would double-load the
      // script. Injection covers only the top frame.
      if (frameId !== 0 || !NO_RECEIVER.test(messageOf(error))) {
        return { reached: false };
      }
    }
    const tab = await deps.getTab(tabId).catch(() => null);
    if (!tab || webOrigin(tab.url) === null) {
      return { reached: false };
    }
    try {
      await deps.injectContent(tabId);
      return toBeginFillResult(await send());
    } catch {
      return { reached: false };
    }
  }
}

function passkeyKey(from: VerifiedSender, nonce: string): string {
  return `${from.tabId}:${from.frameId}:${nonce}`;
}

function passkeyOptionsFit(options: object): boolean {
  try {
    const encoded = JSON.stringify(options);
    return encoded !== undefined && UTF8.encode(encoded).byteLength <= MAX_PASSKEY_OPTIONS_BYTES;
  } catch {
    return false;
  }
}

function isFillFields(value: unknown): value is FillFields {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const fields = value as Record<string, unknown>;
  return typeof fields.username === "boolean" && typeof fields.password === "boolean";
}

function isCardFillFields(value: unknown): value is CardFillFields {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const fields = value as Record<string, unknown>;
  return (
    typeof fields.cardholder_name === "boolean" &&
    typeof fields.number === "boolean" &&
    typeof fields.exp_month === "boolean" &&
    typeof fields.exp_year === "boolean" &&
    typeof fields.code === "boolean"
  );
}

function fieldLength(value: unknown): number | null {
  return typeof value === "number" &&
    Number.isInteger(value) &&
    value > 0 &&
    value <= MAX_FIELD_LENGTH
    ? value
    : null;
}

function parseLimits(value: unknown): FieldLimits | null {
  if (typeof value !== "object" || value === null) {
    return null;
  }
  const limits = value as Record<string, unknown>;
  return { min_length: fieldLength(limits.min_length), max_length: fieldLength(limits.max_length) };
}

function validNonce(nonce: unknown): nonce is string {
  return typeof nonce === "string" && nonce.length > 0 && nonce.length <= MAX_NONCE;
}

// Fields such as `origin` or `path` in the body are never read: the sender decides them.
export function parseToBackground(message: unknown): ToBackground | null {
  if (typeof message !== "object" || message === null) {
    return null;
  }
  const m = message as Record<string, unknown>;
  if (m.kind === "fill_request") {
    if (
      typeof m.nonce !== "string" ||
      m.nonce.length === 0 ||
      m.nonce.length > MAX_NONCE ||
      typeof m.choose !== "boolean" ||
      (m.auto !== undefined && typeof m.auto !== "boolean") ||
      !isFillFields(m.fields)
    ) {
      return null;
    }
    return {
      kind: "fill_request",
      nonce: m.nonce,
      choose: m.choose,
      auto: m.auto === true,
      fields: { username: m.fields.username, password: m.fields.password },
      path: "",
    };
  }
  if (m.kind === "card_fill_request") {
    if (!validNonce(m.nonce) || !isCardFillFields(m.fields)) {
      return null;
    }
    return {
      kind: "card_fill_request",
      nonce: m.nonce,
      fields: {
        cardholder_name: m.fields.cardholder_name,
        number: m.fields.number,
        exp_month: m.fields.exp_month,
        exp_year: m.fields.exp_year,
        code: m.fields.code,
      },
      path: "",
    };
  }
  if (m.kind === "passkey_request") {
    if (
      !validNonce(m.nonce) ||
      (m.ceremony !== "create" && m.ceremony !== "get") ||
      typeof m.options !== "object" ||
      m.options === null
    ) {
      return null;
    }
    return { kind: "passkey_request", nonce: m.nonce, ceremony: m.ceremony, options: m.options };
  }
  if (m.kind === "passkey_cancel") {
    return validNonce(m.nonce) ? { kind: "passkey_cancel", nonce: m.nonce } : null;
  }
  if (m.kind === "save_candidate") {
    if (
      typeof m.username !== "string" ||
      typeof m.password !== "string" ||
      (m.candidate !== "login" && m.candidate !== "change")
    ) {
      return null;
    }
    return {
      kind: "save_candidate",
      username: m.username,
      password: m.password,
      candidate: m.candidate,
      has_current: m.has_current === true,
      path: "",
    };
  }
  if (m.kind === "generate_request") {
    const limits = parseLimits(m.limits);
    return validNonce(m.nonce) && limits
      ? { kind: "generate_request", nonce: m.nonce, limits }
      : null;
  }
  return null;
}
