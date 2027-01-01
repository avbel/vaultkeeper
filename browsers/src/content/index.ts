import { api } from "../shared/api.ts";
import { isSafari } from "../shared/browser.ts";
import type { Theme, ToBackground, ToContent } from "../shared/messages.ts";
import { sameOriginWithAncestors } from "../shared/origin.ts";
import { forwardToBackground } from "../shared/send.ts";
import { iconAction, type ActionDeps } from "./actions.ts";
import { createAutofill } from "./autofill.ts";
import { beginCardFill, beginFill } from "./begin.ts";
import { createCapture } from "./capture.ts";
import { findCardForms, isCardFormField, type CardForm } from "./card-detect.ts";
import { createCardFiller } from "./card-fill.ts";
import { findLoginForms, type LoginForm } from "./detect.ts";
import { composedContains } from "./dom.ts";
import { createFiller, setNativeValue } from "./fill.ts";
import { createGenerator } from "./generate.ts";
import { createIcon } from "./icon.ts";
import { createSend, handleRefusal } from "./outbox.ts";
import { affectsForms, createRescanScheduler } from "./rescan.ts";
import {
  MENU,
  TOAST,
  toastForCardError,
  toastForError,
  toastForGenerateError,
} from "./toast-text.ts";

const GUARD = "__vaultkeeperContentLoaded";
const THEMES: readonly string[] = ["light", "dark", "system"];

const guarded = globalThis as unknown as Record<string, boolean | undefined>;

function deepActiveElement(): Element | null {
  let active = document.activeElement;
  while (active?.shadowRoot?.activeElement) {
    active = active.shadowRoot.activeElement;
  }
  return active;
}

function isToContent(value: unknown): value is ToContent {
  return (
    typeof value === "object" && value !== null && typeof (value as ToContent).kind === "string"
  );
}

// An extension update or reload leaves this script running against a runtime that is gone.
function runtimeGone(): boolean {
  try {
    return !api.runtime.id;
  } catch {
    return true;
  }
}

const SAFARI_ICON_EDGE_INSET = 40;

function main(): void {
  let forms: LoginForm[] = [];
  let cardForms: CardForm[] = [];
  const icon = createIcon({
    edgeInset: isSafari(api.runtime) ? SAFARI_ICON_EDGE_INSET : undefined,
  });
  const filledValues = new WeakMap<HTMLInputElement, string>();

  const send = createSend({
    forward: (message) =>
      forwardToBackground((m: ToBackground) => api.runtime.sendMessage(m), message),
    refused: (message) => {
      handleRefusal(message, { filler, cardFiller, generator, toast: icon.toast });
    },
    orphaned: () => shutDownIfOrphaned(),
  });

  const filler = createFiller({
    send,
    onFilled: (el, value) => {
      filledValues.set(el, el.value);
      capture.markFilled(el, value);
    },
  });

  const cardFiller = createCardFiller({ send });

  const capture = createCapture({
    forms: () => forms,
    rescan: () => rescan(),
    emit: (candidate) => {
      send({ kind: "save_candidate", ...candidate });
    },
  });

  const autofill = createAutofill({ filler });

  const generator = createGenerator({
    send,
    onGenerated: (form, fields, value) => {
      capture.markGenerated(form, fields, value);
    },
  });

  const actionDeps: ActionDeps = {
    fill: (form) => {
      filler.request(form, false);
    },
    generate: (form, anchor) => generator.request(form, anchor),
    cancelFill: () => {
      filler.cancel();
    },
    filledValue: (el) => filledValues.get(el),
    clear: (el) => {
      setNativeValue(el, "");
    },
    toast: icon.toast,
  };

  function rescan(): LoginForm[] {
    forms = findLoginForms(document);
    cardForms = findCardForms(document);
    capture.refresh(forms);
    return forms;
  }

  function rescanCards(): CardForm[] {
    cardForms = findCardForms(document);
    return cardForms;
  }

  const formOf = (el: Element): LoginForm | undefined => {
    const find = () =>
      forms.find(
        (f) => f.username === el || f.password === el || composedContains(f.container, el),
      );
    return find() ?? (rescan(), find());
  };

  const cardFormOf = (el: Element): CardForm | undefined => {
    const find = () => cardForms.find((f) => isCardFormField(f, el));
    return find() ?? (rescanCards(), find());
  };

  const applyTheme = (theme: Theme): void => {
    if (THEMES.includes(theme)) {
      icon.setTheme(theme);
    }
  };

  const onFocusIn = (event: Event): void => {
    const el = event.composedPath()[0];
    if (!(el instanceof HTMLInputElement) || shutDownIfOrphaned()) {
      return;
    }
    const form = formOf(el);
    const action = form && iconAction(form, el, actionDeps);
    if (action) {
      if ("run" in action) {
        icon.show(el, action.run, action.label);
      } else {
        icon.show(el, () => icon.menu(action.choices), action.label);
      }
      return;
    }
    const cardForm = cardFormOf(el);
    if (cardForm) {
      icon.show(el, () => cardFiller.request(cardForm), MENU.fillCardLabel);
      return;
    }
    icon.hide();
  };

  const onFocusOut = (): void => {
    icon.hide();
  };

  const onVisibilityChange = (): void => {
    autofill.attempt(rescan());
  };

  const onMessage = (
    message: unknown,
    sender: chrome.runtime.MessageSender,
    sendResponse: (response: { found: boolean }) => void,
  ): void => {
    if (sender.id !== api.runtime.id || !isToContent(message)) {
      return;
    }
    switch (message.kind) {
      case "begin_fill":
        sendResponse({
          found: beginFill(
            {
              rescan,
              rescanCards,
              active: deepActiveElement,
              filler,
              cardFiller,
              toast: icon.toast,
            },
            message.choose === true,
          ),
        });
        break;
      case "begin_card_fill":
        sendResponse({
          found: beginCardFill({
            rescanCards,
            active: deepActiveElement,
            cardFiller,
            toast: icon.toast,
          }),
        });
        break;
      case "theme":
        applyTheme(message.theme);
        break;
      case "fill_result": {
        applyTheme(message.theme);
        const outcome = filler.applyResult(message);
        if (outcome.claimed && outcome.filled === 0 && !outcome.auto) {
          icon.toast(TOAST.generic);
        }
        break;
      }
      case "fill_error":
        applyTheme(message.theme);
        // `no_auto` is the answer to a fill the user never asked for: nothing to report.
        if (filler.applyError(message) && message.code !== "no_auto") {
          icon.toast(toastForError(message.code));
        }
        break;
      case "card_fill_result": {
        applyTheme(message.theme);
        const outcome = cardFiller.applyResult(message);
        if (outcome.claimed && outcome.filled === 0) {
          icon.toast(TOAST.generic);
        }
        break;
      }
      case "card_fill_error":
        applyTheme(message.theme);
        if (cardFiller.applyError(message)) {
          icon.toast(toastForCardError(message.code));
        }
        break;
      case "generate_result": {
        applyTheme(message.theme);
        const outcome = generator.applyResult(message);
        if (outcome !== "ignored") {
          const filled = message.saves ? TOAST.generated : TOAST.generatedPrivate;
          icon.toast(outcome === "filled" ? filled : TOAST.generatedChanged);
        }
        break;
      }
      case "generate_error":
        applyTheme(message.theme);
        if (generator.applyError(message)) {
          icon.toast(toastForGenerateError(message.code));
        }
        break;
      case "passkey_result":
        // The passkey relay answers these.
        break;
    }
  };

  // Any change can move the field the icon sits on; only some can change the forms.
  const scheduler = createRescanScheduler((relevant) => {
    if (relevant) {
      autofill.attempt(rescan());
    }
    icon.reposition();
  });

  const observer = new MutationObserver((records) => {
    if (!shutDownIfOrphaned()) {
      scheduler.schedule(affectsForms(records));
    }
  });

  function shutDownIfOrphaned(): boolean {
    if (!runtimeGone()) {
      return false;
    }
    observer.disconnect();
    scheduler.cancel();
    capture.dispose();
    document.removeEventListener("focusin", onFocusIn, true);
    document.removeEventListener("focusout", onFocusOut, true);
    document.removeEventListener("visibilitychange", onVisibilityChange);
    window.removeEventListener("resize", icon.reposition);
    window.removeEventListener("scroll", icon.reposition, true);
    try {
      api.runtime.onMessage.removeListener(onMessage);
    } catch {
      // A dead runtime may refuse; its listeners are never called again either way.
    }
    icon.host.remove();
    delete guarded[GUARD];
    return true;
  }

  document.addEventListener("focusin", onFocusIn, true);
  document.addEventListener("focusout", onFocusOut, true);
  document.addEventListener("visibilitychange", onVisibilityChange);
  window.addEventListener("resize", icon.reposition);
  window.addEventListener("scroll", icon.reposition, true);
  api.runtime.onMessage.addListener(onMessage);
  observer.observe(document.documentElement, {
    childList: true,
    subtree: true,
    attributes: true,
    attributeFilter: ["style", "class", "hidden", "disabled", "readonly", "type"],
  });

  autofill.attempt(rescan());
  document.documentElement.append(icon.host);
}

// A page open before the extension loaded gets the script injected on demand; running it twice
// in the same isolated world would register every listener and a second icon again. A script
// that shut itself down after an update clears the flag, so a later injection runs again.
if (!guarded[GUARD] && sameOriginWithAncestors(window)) {
  guarded[GUARD] = true;
  main();
}
