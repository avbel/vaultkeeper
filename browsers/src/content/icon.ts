import type { Theme } from "../shared/messages.ts";
import { SHIELD_PATH } from "../shared/shield.ts";
import { SHADOW_TOKENS } from "./theme-css.ts";
import { MENU } from "./toast-text.ts";

const SVG_NS = "http://www.w3.org/2000/svg";
const BUTTON_SIZE = 20;
const EDGE_INSET = 4;
const TOAST_MS = 3500;
const MAX_Z_INDEX = "2147483647";
const MENU_GAP = 4;

const STYLE = `
${SHADOW_TOKENS}
:host { font-family: var(--font); }
button {
  all: unset; box-sizing: border-box; position: fixed; width: ${BUTTON_SIZE}px; height: ${BUTTON_SIZE}px;
  display: none; align-items: center; justify-content: center; cursor: pointer; pointer-events: auto;
  color: var(--accent); background: var(--surface); border: 1px solid var(--border);
  border-radius: var(--radius-control);
}
button[data-shown] { display: flex; }
button:hover { background: var(--hover); }
button:focus-visible { outline: 2px solid var(--accent); }
.menu {
  position: fixed; display: flex; flex-direction: column; pointer-events: auto; padding: 4px; background: var(--surface-popup);
  border: 1px solid var(--border); border-radius: var(--radius-popup); box-shadow: 0 4px 16px var(--shadow);
  max-width: min(320px, calc(100vw - 16px));
}
.menu[hidden] { display: none; }
.menu button.choice {
  position: static; display: flex; width: auto; height: auto; padding: var(--gap) var(--padding);
  font-size: var(--font-body); color: var(--text); background: transparent; border: none;
  white-space: normal; text-align: left; justify-content: flex-start;
}
.menu button.choice:hover { background: var(--hover); }
.toast {
  position: fixed; right: var(--padding); bottom: var(--padding); max-width: 320px; pointer-events: none;
  padding: var(--gap) var(--padding); font-size: var(--font-body); color: var(--text);
  background: var(--surface-popup); border: 1px solid var(--border); border-radius: var(--radius-popup);
  box-shadow: 0 4px 16px var(--shadow);
}
`;

function shieldSvg(): SVGSVGElement {
  const svg = document.createElementNS(SVG_NS, "svg");
  for (const [name, value] of Object.entries({
    width: "16",
    height: "16",
    viewBox: "0 0 16 16",
    fill: "currentColor",
    "aria-hidden": "true",
  })) {
    svg.setAttribute(name, value);
  }
  const path = document.createElementNS(SVG_NS, "path");
  path.setAttribute("fill-rule", "evenodd");
  path.setAttribute("d", SHIELD_PATH);
  svg.append(path);
  return svg;
}

export interface IconOptions {
  shadowMode?: "open" | "closed";
  isTrusted?: (event: Event) => boolean;
  edgeInset?: number;
}

export interface MenuChoice {
  text: string;
  onChoose: () => void;
}

export interface Icon {
  host: HTMLElement;
  show: (field: HTMLInputElement, onClick: () => void, label?: string) => void;
  /** A menu under the icon; a trusted click on a choice closes it and runs that choice. */
  menu: (choices: MenuChoice[]) => void;
  hide: () => void;
  reposition: () => void;
  toast: (text: string) => void;
  setTheme: (theme: Theme) => void;
  target: () => HTMLInputElement | null;
}

export function createIcon(options: IconOptions = {}): Icon {
  const trusted = options.isTrusted ?? ((event: Event) => event.isTrusted);
  const edgeInset = options.edgeInset ?? EDGE_INSET;
  const host = document.createElement("div");
  host.style.cssText = `all: initial; position: fixed; inset: 0; z-index: ${MAX_Z_INDEX}; pointer-events: none;`;
  const shadow = host.attachShadow({ mode: options.shadowMode ?? "closed" });
  const style = document.createElement("style");
  style.textContent = STYLE;
  const button = document.createElement("button");
  button.type = "button";
  button.setAttribute("aria-label", MENU.fillLabel);
  button.append(shieldSvg());
  const menuEl = document.createElement("div");
  menuEl.className = "menu";
  menuEl.setAttribute("role", "menu");
  menuEl.hidden = true;
  const toastEl = document.createElement("div");
  toastEl.className = "toast";
  toastEl.setAttribute("role", "status");
  toastEl.hidden = true;
  shadow.append(style, button, menuEl, toastEl);

  let field: HTMLInputElement | null = null;
  let onClick: (() => void) | null = null;
  let toastTimer: ReturnType<typeof setTimeout> | undefined;

  // Keeps focus in the page field so the click does not blur it and hide the icon first.
  const keepFocus = (event: Event): void => {
    event.preventDefault();
  };
  button.addEventListener("mousedown", keepFocus);
  menuEl.addEventListener("mousedown", keepFocus);

  const choiceButton = (choice: MenuChoice): HTMLButtonElement => {
    const el = document.createElement("button");
    el.type = "button";
    el.className = "choice";
    el.setAttribute("role", "menuitem");
    el.textContent = choice.text;
    // A closed menu's buttons are detached but keep their handlers.
    el.addEventListener("click", (event) => {
      if (!trusted(event) || !el.isConnected) {
        return;
      }
      closeMenu();
      choice.onChoose();
    });
    return el;
  };

  button.addEventListener("click", (event) => {
    if (!trusted(event)) {
      return;
    }
    onClick?.();
  });

  const closeMenu = (): void => {
    menuEl.replaceChildren();
    menuEl.hidden = true;
  };

  const iconLeft = (rect: DOMRect): number => {
    const preferred = rect.right - BUTTON_SIZE - edgeInset;
    return Number.isFinite(rect.left) ? Math.max(rect.left + EDGE_INSET, preferred) : preferred;
  };

  const placeMenu = (rect: DOMRect): void => {
    menuEl.style.left = `${Math.round(iconLeft(rect))}px`;
    menuEl.style.top = `${Math.round(rect.bottom + MENU_GAP)}px`;
  };

  const hide = (): void => {
    field = null;
    onClick = null;
    closeMenu();
    button.removeAttribute("data-shown");
  };

  const reposition = (): void => {
    if (!field) {
      return;
    }
    if (!field.isConnected || field.getClientRects().length === 0) {
      hide();
      return;
    }
    const rect = field.getBoundingClientRect();
    button.style.left = `${Math.round(iconLeft(rect))}px`;
    button.style.top = `${Math.round(rect.top + (rect.height - BUTTON_SIZE) / 2)}px`;
    button.setAttribute("data-shown", "");
    placeMenu(rect);
  };

  return {
    host,
    show(target, handler, label = MENU.fillLabel) {
      if (field !== target) {
        closeMenu();
      }
      field = target;
      onClick = handler;
      button.setAttribute("aria-label", label);
      reposition();
    },
    menu(choices) {
      if (!field) {
        return;
      }
      menuEl.replaceChildren(...choices.map(choiceButton));
      menuEl.hidden = false;
      reposition();
    },
    hide,
    reposition,
    target: () => field,
    toast(text) {
      toastEl.textContent = text;
      toastEl.hidden = false;
      clearTimeout(toastTimer);
      toastTimer = setTimeout(() => {
        toastEl.hidden = true;
      }, TOAST_MS);
    },
    setTheme(theme) {
      if (theme === "system") {
        host.removeAttribute("data-theme");
      } else {
        host.setAttribute("data-theme", theme);
      }
    },
  };
}
