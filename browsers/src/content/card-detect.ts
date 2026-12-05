import { composedClosest, composedContains, composedParent } from "./dom.ts";

export type CardFieldElement = HTMLInputElement | HTMLSelectElement;

export interface CardForm {
  cardholderName?: HTMLInputElement;
  number?: HTMLInputElement;
  exp?: HTMLInputElement;
  expMonth?: CardFieldElement;
  expYear?: CardFieldElement;
  code?: HTMLInputElement;
  container: Element;
}

export interface CardDetectOptions {
  isVisible?: (el: CardFieldElement) => boolean;
}

type CardFieldKind = "cardholderName" | "number" | "exp" | "expMonth" | "expYear" | "code";

interface Classified {
  el: CardFieldElement;
  kind: CardFieldKind;
  explicit: boolean;
}

const MIN_SIZE_PX = 8;
const MIN_OPACITY = 0.1;
const CARD_INPUT_TYPES = new Set(["text", "tel", "number"]);

const EXCLUDED_WORDS =
  /gift|promo|coupon|voucher|discount|loyalty|member|reward|search|captcha|otp|one.?time|2fa|sms|email|e-?mail|phone|mobile|postal|zip|routing|iban|swift|ssn|passport|license/i;

const NUMBER_PATTERN =
  /card.?num|cc.?num|credit.?card|debit.?card|card.?no\b|cardno|account.?num.*card|\bpan\b/i;
const NAME_PATTERN = /card.?holder|name.?on.?card|cc.?name|card.?name|holder.?name/i;
const CODE_PATTERN = /\bcvv\b|\bcvc\b|\bcsc\b|\bcvn\b|cvv2|cvc2|security.?code|card.?code/i;
const EXP_MONTH_PATTERN =
  /\bexp(?:ir\w*)?[\s_-]*(?:month|mm)\b|\b(?:month|mm)[\s_-]*exp|\bcc.?month\b|\bcard.?month\b/i;
const EXP_YEAR_PATTERN =
  /\bexp(?:ir\w*)?[\s_-]*(?:year|yy(?:yy)?)\b|\b(?:year|yy(?:yy)?)[\s_-]*exp|\bcc.?year\b|\bcard.?year\b/i;
const EXP_FORMAT_PATTERN = /\bmm\s*[/-]\s*yy(?:yy)?\b/i;
const EXP_COMBINED_PATTERN = /expir|exp.?date|valid.?thru|valid.?until/i;

export function isVisibleCardControl(el: CardFieldElement): boolean {
  if (!el.isConnected || el.disabled) {
    return false;
  }
  if (el instanceof HTMLInputElement && el.readOnly) {
    return false;
  }
  if (el.getClientRects().length === 0) {
    return false;
  }
  const rect = el.getBoundingClientRect();
  if (rect.width < MIN_SIZE_PX || rect.height < MIN_SIZE_PX) {
    return false;
  }
  const style = el.ownerDocument.defaultView?.getComputedStyle(el);
  if (!style) {
    return false;
  }
  if (style.visibility === "hidden" || style.visibility === "collapse") {
    return false;
  }
  const opacity = Number.parseFloat(style.opacity);
  return Number.isNaN(opacity) || opacity >= MIN_OPACITY;
}

function autocompleteTokens(el: CardFieldElement): Set<string> {
  const raw = el.getAttribute("autocomplete") ?? "";
  return new Set(raw.toLowerCase().split(/\s+/).filter(Boolean));
}

function collectControls(root: ParentNode, out: CardFieldElement[]): void {
  for (const el of root.querySelectorAll("*")) {
    if (el.localName === "input" || el.localName === "select") {
      out.push(el as CardFieldElement);
    }
    if (el.shadowRoot) {
      collectControls(el.shadowRoot, out);
    }
  }
}

function controlHints(el: CardFieldElement): string {
  const parts = [
    el.name,
    el.id,
    el.title,
    el.getAttribute("aria-label") ?? "",
    el.getAttribute("data-testid") ?? "",
  ];
  if (el instanceof HTMLInputElement) {
    parts.push(el.placeholder);
  }
  for (const label of el.labels ?? []) {
    parts.push(label.textContent ?? "");
  }
  const root = el.getRootNode() as Document | ShadowRoot;
  for (const id of (el.getAttribute("aria-labelledby") ?? "").split(/\s+/).filter(Boolean)) {
    parts.push(root.getElementById(id)?.textContent ?? "");
  }
  return parts.join(" ").replace(/[_-]+/g, " ");
}

function byAutocomplete(el: CardFieldElement): CardFieldKind | undefined {
  const tokens = autocompleteTokens(el);
  if (el instanceof HTMLInputElement) {
    if (tokens.has("cc-number")) {
      return "number";
    }
    if (tokens.has("cc-name")) {
      return "cardholderName";
    }
    if (tokens.has("cc-exp")) {
      return "exp";
    }
    if (tokens.has("cc-csc")) {
      return "code";
    }
  }
  if (tokens.has("cc-exp-month")) {
    return "expMonth";
  }
  if (tokens.has("cc-exp-year")) {
    return "expYear";
  }
  return undefined;
}

function classifyControl(el: CardFieldElement): Classified | undefined {
  const explicit = byAutocomplete(el);
  if (explicit) {
    if (el instanceof HTMLInputElement) {
      const allowed =
        explicit === "code"
          ? CARD_INPUT_TYPES.has(el.type) || el.type === "password"
          : CARD_INPUT_TYPES.has(el.type);
      if (!allowed) {
        return undefined;
      }
    }
    return { el, kind: explicit, explicit: true };
  }

  const tokens = autocompleteTokens(el);
  if (
    tokens.has("username") ||
    tokens.has("current-password") ||
    tokens.has("new-password") ||
    tokens.has("one-time-code") ||
    tokens.has("email")
  ) {
    return undefined;
  }

  const hints = controlHints(el);
  if (EXCLUDED_WORDS.test(hints)) {
    return undefined;
  }

  if (el instanceof HTMLSelectElement) {
    if (EXP_MONTH_PATTERN.test(hints)) {
      return { el, kind: "expMonth", explicit: false };
    }
    if (EXP_YEAR_PATTERN.test(hints)) {
      return { el, kind: "expYear", explicit: false };
    }
    return undefined;
  }

  // Some checkout forms mask CVV with type="password".
  if (el.type === "password") {
    return CODE_PATTERN.test(hints) ? { el, kind: "code", explicit: false } : undefined;
  }
  if (!CARD_INPUT_TYPES.has(el.type)) {
    return undefined;
  }
  if (NUMBER_PATTERN.test(hints)) {
    return { el, kind: "number", explicit: false };
  }
  if (CODE_PATTERN.test(hints)) {
    return { el, kind: "code", explicit: false };
  }
  if (EXP_FORMAT_PATTERN.test(hints)) {
    return { el, kind: "exp", explicit: false };
  }
  if (EXP_MONTH_PATTERN.test(hints)) {
    return { el, kind: "expMonth", explicit: false };
  }
  if (EXP_YEAR_PATTERN.test(hints)) {
    return { el, kind: "expYear", explicit: false };
  }
  if (EXP_COMBINED_PATTERN.test(hints)) {
    return { el, kind: "exp", explicit: false };
  }
  if (NAME_PATTERN.test(hints)) {
    return { el, kind: "cardholderName", explicit: false };
  }
  return undefined;
}

function containerOf(el: CardFieldElement): Element {
  const form = composedClosest(el, "form");
  if (form) {
    return form;
  }
  // Climb at most a few wrapper elements when there is no <form>, stopping before <body>.
  let current = composedParent(el);
  let best = current ?? el;
  for (let depth = 0; depth < 3 && current; depth++) {
    if (current.localName === "body" || current.localName === "html") {
      break;
    }
    best = current;
    current = composedParent(current);
  }
  return best;
}

interface CardGroup {
  container: Element;
  items: Classified[];
}

function groupClassified(items: Classified[]): CardGroup[] {
  const groups: CardGroup[] = [];
  for (const item of items) {
    const container = containerOf(item.el);
    const hit = groups.find(
      (g) => composedContains(g.container, container) || composedContains(container, g.container),
    );
    if (!hit) {
      groups.push({ container, items: [item] });
      continue;
    }
    if (composedContains(container, hit.container)) {
      hit.container = container;
    }
    hit.items.push(item);
  }
  return groups;
}

function toCardForm(group: CardGroup): CardForm | undefined {
  const form: CardForm = { container: group.container };
  let distinctKinds = 0;
  let hasExplicit = false;

  for (const item of group.items) {
    if (item.explicit) {
      hasExplicit = true;
    }
    switch (item.kind) {
      case "cardholderName":
        if (!form.cardholderName && item.el instanceof HTMLInputElement) {
          form.cardholderName = item.el;
          distinctKinds++;
        }
        break;
      case "number":
        if (!form.number && item.el instanceof HTMLInputElement) {
          form.number = item.el;
          distinctKinds++;
        }
        break;
      case "exp":
        if (!form.exp && item.el instanceof HTMLInputElement) {
          form.exp = item.el;
          distinctKinds++;
        }
        break;
      case "expMonth":
        if (!form.expMonth) {
          form.expMonth = item.el;
          distinctKinds++;
        }
        break;
      case "expYear":
        if (!form.expYear) {
          form.expYear = item.el;
          distinctKinds++;
        }
        break;
      case "code":
        if (!form.code && item.el instanceof HTMLInputElement) {
          form.code = item.el;
          distinctKinds++;
        }
        break;
    }
  }

  // Require an explicit cc-* token, a card number field, or at least two distinct card fields.
  if (!hasExplicit && !form.number && distinctKinds < 2) {
    return undefined;
  }
  return form;
}

export function cardFormFields(form: CardForm): CardFieldElement[] {
  return [
    form.cardholderName,
    form.number,
    form.exp,
    form.expMonth,
    form.expYear,
    form.code,
  ].filter((el): el is CardFieldElement => el !== undefined);
}

export function isCardFormField(form: CardForm, el: Element): boolean {
  return cardFormFields(form).includes(el as CardFieldElement);
}

export function findCardForms(root: ParentNode, options: CardDetectOptions = {}): CardForm[] {
  const visible = options.isVisible ?? isVisibleCardControl;
  const all: CardFieldElement[] = [];
  collectControls(root, all);
  const order = new Map<Element, number>(all.map((el, index) => [el, index]));
  const classified: Classified[] = [];
  for (const el of all) {
    if (!visible(el)) {
      continue;
    }
    const hit = classifyControl(el);
    if (hit) {
      classified.push(hit);
    }
  }
  return groupClassified(classified)
    .map(toCardForm)
    .filter((form): form is CardForm => form !== undefined)
    .sort((a, b) => {
      const firstA = Math.min(...cardFormFields(a).map((el) => order.get(el) ?? Infinity));
      const firstB = Math.min(...cardFormFields(b).map((el) => order.get(el) ?? Infinity));
      return firstA - firstB;
    });
}
