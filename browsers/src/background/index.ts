import { api } from "../shared/api.ts";
import { isSafari, messageTarget } from "../shared/browser.ts";
import { t } from "../shared/i18n.ts";
import { NATIVE_HOST_NAME } from "../shared/ids.ts";
import {
  POPUP_KINDS,
  type PopupPush,
  type PopupRequest,
  type PopupStatus,
} from "../shared/popup.ts";
import type { Theme } from "../shared/protocol.ts";
import { NativeClient } from "./native.ts";
import { callerString, getOrCreateKeyPair, hasKeyPair, resetPairing } from "./pairing.ts";
import { createPopupHandler } from "./popup-handler.ts";
import { createRouter, type SenderLike } from "./router.ts";
import { createSafariPort } from "./safari-port.ts";
import { Session } from "./session.ts";

const MENU_FILL = "vaultkeeper-fill";
const MENU_CHOOSE = "vaultkeeper-choose";
const MENU_FILL_CARD = "vaultkeeper-fill-card";

let lastTheme: Theme | null = null;

const native = new NativeClient({
  connectNative: (name) =>
    isSafari(api.runtime)
      ? createSafariPort({
          sendNativeMessage: (message) => api.runtime.sendNativeMessage(NATIVE_HOST_NAME, message),
          holdBackground: () => api.runtime.connectNative(NATIVE_HOST_NAME),
        })
      : (api.runtime.connectNative(name) as never),
  lastError: () => api.runtime.lastError?.message,
});

const session = new Session({
  native,
  keys: () => getOrCreateKeyPair(),
  resetKeys: () => resetPairing(),
  caller: callerString(api.runtime),
  extensionVersion: api.runtime.getManifest().version,
  onChange: (status) => {
    pushStatus(status);
    if (status.theme !== lastTheme) {
      lastTheme = status.theme;
      void broadcastTheme(status.theme);
    }
  },
});

function pushStatus(status: PopupStatus): void {
  const push: PopupPush = { kind: "popup_status_changed", status };
  // Rejects when no popup is open.
  Promise.resolve(api.runtime.sendMessage(push)).catch(() => undefined);
}

async function broadcastTheme(theme: Theme): Promise<void> {
  const tabs = await api.tabs.query({ url: ["https://*/*", "http://*/*"] });
  for (const tab of tabs) {
    if (tab.id !== undefined) {
      Promise.resolve(api.tabs.sendMessage(tab.id, { kind: "theme", theme })).catch(
        () => undefined,
      );
    }
  }
}

const router = createRouter({
  runtimeId: api.runtime.id,
  getTab: (tabId) => api.tabs.get(tabId),
  sendToTab: (tabId, message, frameId, documentId) =>
    api.tabs.sendMessage(tabId, message, messageTarget(isSafari(api.runtime), frameId, documentId)),
  injectContent: async (tabId) => {
    await api.scripting.executeScript({ target: { tabId, frameIds: [0] }, files: ["content.js"] });
  },
  session,
});

const popup = createPopupHandler({
  runtimeId: api.runtime.id,
  popupUrl: api.runtime.getURL("popup.html"),
  activeTabId: async () => {
    const [tab] = await api.tabs.query({ active: true, currentWindow: true });
    return tab?.id;
  },
  beginFill: (tabId, choose) => router.beginFill(tabId, choose),
  beginCardFill: (tabId) => router.beginCardFill(tabId),
  session,
});

function isPopupRequest(message: unknown): message is PopupRequest {
  return (
    typeof message === "object" &&
    message !== null &&
    POPUP_KINDS.includes((message as { kind?: unknown }).kind as string)
  );
}

api.runtime.onMessage.addListener((message: unknown, sender, sendResponse) => {
  const reply = isPopupRequest(message)
    ? popup(message, sender as SenderLike)
    : router.handleContentMessage(message, sender as SenderLike);
  reply.then(sendResponse, () => {
    sendResponse({ ok: false });
  });
  return true;
});

async function fillActiveTab(
  tabId: number | undefined,
  choose: boolean,
  frameId = 0,
): Promise<void> {
  if (tabId === undefined) {
    return;
  }
  await router.beginFill(tabId, choose, frameId).catch(() => undefined);
}

api.commands.onCommand.addListener((command, tab) => {
  if (command === "fill") {
    void fillActiveTab(tab?.id, false);
  }
});

api.contextMenus.onClicked.addListener((info, tab) => {
  const frameId = info.frameId ?? 0;
  if (info.menuItemId === MENU_FILL) {
    void fillActiveTab(tab?.id, false, frameId);
  } else if (info.menuItemId === MENU_CHOOSE) {
    void fillActiveTab(tab?.id, true, frameId);
  } else if (info.menuItemId === MENU_FILL_CARD && tab?.id !== undefined) {
    void router.beginCardFill(tab.id, frameId).catch(() => undefined);
  }
});

// Restored tabs load while the browser starts, and an automatic fill only goes over a connection
// that is already up. A browser that was never set up has no key yet and would only raise a
// pairing prompt, so it waits for the user's first click.
api.runtime.onStartup.addListener(() => {
  hasKeyPair()
    .then((known) => (known ? session.ensureReady() : undefined))
    .catch(() => undefined);
});

let menusAdded = false;

function addMenus(): void {
  // An update can raise both events in one start, and a second round would repeat the ids.
  if (menusAdded) {
    return;
  }
  menusAdded = true;
  api.contextMenus.removeAll(() => {
    api.contextMenus.create({
      id: MENU_FILL,
      title: t("context_menu_fill"),
      contexts: ["editable"],
    });
    api.contextMenus.create({
      id: MENU_CHOOSE,
      title: t("context_menu_choose"),
      contexts: ["editable"],
    });
    api.contextMenus.create({
      id: MENU_FILL_CARD,
      title: t("context_menu_fill_card"),
      contexts: ["editable"],
    });
  });
}

api.runtime.onInstalled.addListener(addMenus);

// Safari forgets the menus when it quits; the other browsers keep them.
if (isSafari(api.runtime)) {
  api.runtime.onStartup.addListener(addMenus);
}
