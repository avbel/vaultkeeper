import { api } from "../shared/api.ts";
import { isSafari } from "../shared/browser.ts";
import { t } from "../shared/i18n.ts";
import type { PopupPush, PopupRequest, PopupStatus } from "../shared/popup.ts";
import { NOTICE_NO_RESPONSE, replyNotice } from "./notice.ts";
import { unavailableMessage } from "./unavailable.ts";

const SITE_ORIGINS = ["https://*/*", "http://*/*"];

let siteAccess = true;
let status: PopupStatus | null = null;
let busy = false;
let notice: string | null = null;

const root = document.getElementById("root") as HTMLElement;

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  props: { class?: string; text?: string } = {},
  children: Node[] = [],
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (props.class) {
    node.className = props.class;
  }
  if (props.text !== undefined) {
    node.textContent = props.text;
  }
  node.append(...children);
  return node;
}

function icon(name: string): HTMLElement {
  const span = el("span", { class: "icon" });
  span.style.setProperty("--icon", `url("icons/${name}.svg")`);
  span.setAttribute("aria-hidden", "true");
  return span;
}

function message(kind: "" | "warn" | "danger", iconName: string, text: string): HTMLElement {
  return el("p", { class: `message ${kind}`.trim() }, [icon(iconName), el("span", { text })]);
}

function button(label: string, onClick: () => void, primary = false): HTMLButtonElement {
  const node = el("button", { text: label, class: primary ? "primary" : "" });
  node.type = "button";
  node.disabled = busy;
  node.addEventListener("click", onClick);
  return node;
}

async function send(request: PopupRequest): Promise<unknown> {
  return api.runtime.sendMessage(request);
}

async function refresh(): Promise<void> {
  const reply = (await send({ kind: "popup_status" })) as { status?: PopupStatus } | undefined;
  if (reply?.status) {
    status = reply.status;
    render();
  }
}

// The popup closes only when the request succeeded; otherwise it stays open and says why.
async function runBusy(request: PopupRequest, closeAfter: boolean): Promise<void> {
  busy = true;
  notice = null;
  render();
  let closeNow = closeAfter;
  try {
    notice = replyNotice(request, await send(request));
    closeNow = closeAfter && notice === null;
  } catch {
    notice = NOTICE_NO_RESPONSE;
    closeNow = false;
  } finally {
    busy = false;
  }
  if (closeNow) {
    window.close();
  } else {
    render();
  }
}

function body(current: PopupStatus | null): HTMLElement[] {
  if (!siteAccess) {
    return [message("warn", "warning", t("popup_no_site_access"))];
  }
  if (!current || current.phase === "idle" || current.phase === "connecting") {
    return [el("p", { class: "hint", text: t("popup_connecting") })];
  }
  switch (current.phase) {
    case "unavailable": {
      const known = unavailableMessage(current.reason ?? "");
      const text = known?.text ?? t("popup_cannot_reach");
      const hint = known?.hint ?? current.reason ?? "";
      return [
        message("danger", "warning", text),
        el("p", { class: "hint", text: hint }),
        button(t("popup_try_again"), () => void refresh()),
        ...resetPairingControls(),
      ];
    }
    case "denied":
      return [
        message("danger", "warning", t("popup_denied")),
        button(t("popup_try_again"), () => void refresh()),
        ...resetPairingControls(),
      ];
    case "error":
      return [
        message(
          "danger",
          "warning",
          t("popup_error", { reason: current.reason ?? t("popup_unknown_reason") }),
        ),
        button(t("popup_try_again"), () => void refresh()),
        ...resetPairingControls(),
      ];
    case "pairing":
      return [
        el("p", { text: t("popup_pairing_prompt") }),
        el("div", { class: "code", text: current.fingerprint ?? "" }),
      ];
    default:
      return readyBody(current);
  }
}

function resetPairingControls(): HTMLElement[] {
  return [
    el("p", {
      class: "hint",
      text: t("popup_reset_pairing_hint"),
    }),
    button(t("popup_reset_pairing"), () => void runBusy({ kind: "popup_reset_pairing" }, false)),
  ];
}

function readyBody(current: PopupStatus): HTMLElement[] {
  if (current.state === "logged_out") {
    return [
      message("warn", "lock", t("popup_sign_in_first")),
      el("div", { class: "actions" }, [
        button(
          t("popup_open_app"),
          () => void runBusy({ kind: "popup_open_app", view: "manager" }, true),
          true,
        ),
      ]),
    ];
  }
  if (current.state === "locked") {
    return [
      message("", "lock", t("popup_locked")),
      el("div", { class: "actions" }, [
        button(t("popup_unlock"), () => void runBusy({ kind: "popup_unlock" }, true), true),
      ]),
    ];
  }
  return [
    el("div", { class: "actions" }, [
      button(
        t("popup_fill_page"),
        () => void runBusy({ kind: "popup_fill", choose: false }, true),
        true,
      ),
      button(
        t("popup_choose_login"),
        () => void runBusy({ kind: "popup_fill", choose: true }, true),
      ),
      button(t("popup_fill_card"), () => void runBusy({ kind: "popup_fill_card" }, true)),
      button(
        t("popup_open_app"),
        () => void runBusy({ kind: "popup_open_app", view: "manager" }, true),
      ),
    ]),
  ];
}

function render(): void {
  const theme = status?.theme ?? "system";
  if (theme === "system") {
    delete document.documentElement.dataset.theme;
  } else {
    document.documentElement.dataset.theme = theme;
  }
  const nodes: Node[] = [
    el("header", {}, [icon("shield"), el("span", { text: t("popup_header") })]),
    ...body(status),
    ...(notice ? [message("warn", "warning", notice)] : []),
  ];
  if (status?.fingerprint) {
    nodes.push(
      el("footer", {}, [
        document.createTextNode(`${t("popup_footer_browser")} `),
        el("span", { class: "mono", text: status.fingerprint }),
      ]),
    );
  }
  root.replaceChildren(...nodes);
}

api.runtime.onMessage.addListener((message: unknown, sender) => {
  const push = message as PopupPush | undefined;
  if (sender.id === api.runtime.id && !sender.tab && push?.kind === "popup_status_changed") {
    status = push.status;
    render();
  }
  return false;
});

async function start(): Promise<void> {
  render();
  siteAccess = isSafari(api.runtime)
    ? true
    : await Promise.resolve(api.permissions.contains({ origins: SITE_ORIGINS })).catch(() => true);
  render();
  if (siteAccess) {
    await refresh();
  }
}

void start();
