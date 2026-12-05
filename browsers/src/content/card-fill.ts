import type { CardFillFields, ToBackground, ToContent } from "../shared/messages.ts";
import { isVisibleCardControl, type CardFieldElement, type CardForm } from "./card-detect.ts";
import { NONCE_TTL_MS, setNativeValue } from "./fill.ts";

type CardFillResultMessage = Extract<ToContent, { kind: "card_fill_result" }>;
type CardFillErrorMessage = Extract<ToContent, { kind: "card_fill_error" }>;

export interface CardFillDeps {
  send: (message: ToBackground) => void;
  isVisible?: (el: CardFieldElement) => boolean;
  now?: () => number;
  origin?: () => string;
  path?: () => string;
}

export interface CardFillOutcome {
  claimed: boolean;
  filled: number;
}

export interface CardFiller {
  /** Always explicit: opens the Vaultkeeper card picker so the user chooses which card to fill. */
  request: (form: CardForm) => boolean;
  applyResult: (message: CardFillResultMessage) => CardFillOutcome;
  applyError: (message: CardFillErrorMessage) => boolean;
  cancel: (nonce?: string) => boolean;
  isPending: () => boolean;
}

interface PendingCard {
  nonce: string;
  origin: string;
  createdAt: number;
  cardholderName?: HTMLInputElement;
  number?: HTMLInputElement;
  exp?: HTMLInputElement;
  expMonth?: CardFieldElement;
  expYear?: CardFieldElement;
  code?: HTMLInputElement;
}

const MONTH_NAMES = [
  "january",
  "february",
  "march",
  "april",
  "may",
  "june",
  "july",
  "august",
  "september",
  "october",
  "november",
  "december",
];

function randomNonce(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function setNativeSelectValue(el: HTMLSelectElement, value: string): void {
  const descriptor = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value");
  if (!descriptor?.set) {
    return;
  }
  descriptor.set.call(el, value);
  el.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
  el.dispatchEvent(new Event("change", { bubbles: true }));
}

function normalizeMonth(raw: string | null): number | null {
  if (!raw) {
    return null;
  }
  const num = Number.parseInt(raw.trim(), 10);
  return Number.isInteger(num) && num >= 1 && num <= 12 ? num : null;
}

function normalizeYear(raw: string | null): string | null {
  if (!raw) {
    return null;
  }
  const digits = raw.replace(/\D/g, "");
  if (digits.length === 4) {
    return digits;
  }
  if (digits.length === 2) {
    return `20${digits}`;
  }
  return null;
}

function formatCombinedExpiry(el: HTMLInputElement, month: number, fullYear: string): string {
  const mm = String(month).padStart(2, "0");
  const yy = fullYear.slice(-2);
  const placeholder = el.placeholder.toLowerCase();
  if (placeholder.includes("yyyy")) {
    return `${mm}/${fullYear}`;
  }
  if (/\byy\b/.test(placeholder)) {
    return `${mm}/${yy}`;
  }
  if (el.maxLength >= 7) {
    return `${mm}/${fullYear}`;
  }
  if (el.maxLength === 4) {
    return `${mm}${yy}`;
  }
  return `${mm}/${yy}`;
}

function selectMonthOption(el: HTMLSelectElement, month: number): boolean {
  const unpadded = String(month);
  const padded = unpadded.padStart(2, "0");
  const fullName = MONTH_NAMES[month - 1] ?? "";
  const shortName = fullName.slice(0, 3);

  for (const option of Array.from(el.options)) {
    const val = option.value.trim().toLowerCase();
    const text = (option.textContent ?? "").trim().toLowerCase();
    if (
      val === padded ||
      val === unpadded ||
      text === padded ||
      text === unpadded ||
      text.startsWith(`${padded} `) ||
      text.startsWith(`${padded}-`) ||
      text.startsWith(`${padded}/`) ||
      (fullName &&
        (val === fullName ||
          val === shortName ||
          text.includes(fullName) ||
          text.startsWith(shortName)))
    ) {
      setNativeSelectValue(el, option.value);
      return true;
    }
  }
  return false;
}

function selectYearOption(el: HTMLSelectElement, fullYear: string): boolean {
  const shortYear = fullYear.slice(-2);
  for (const option of Array.from(el.options)) {
    const val = option.value.trim();
    const text = (option.textContent ?? "").trim();
    if (val === fullYear || val === shortYear || text === fullYear || text === shortYear) {
      setNativeSelectValue(el, option.value);
      return true;
    }
  }
  return false;
}

export function createCardFiller(deps: CardFillDeps): CardFiller {
  const visible = deps.isVisible ?? isVisibleCardControl;
  const now = deps.now ?? (() => Date.now());
  const origin = deps.origin ?? (() => location.origin);
  const path = deps.path ?? (() => location.pathname);
  let pending: PendingCard | null = null;

  const live = (p: PendingCard): boolean => now() - p.createdAt < NONCE_TTL_MS;

  const claim = (nonce: string): PendingCard | null => {
    const current = pending;
    if (!current || current.nonce !== nonce) {
      return null;
    }
    pending = null;
    if (!live(current) || origin() !== current.origin) {
      return null;
    }
    return current;
  };

  const writeInput = (el: HTMLInputElement | undefined, value: string | null): number => {
    if (!el || value === null || !visible(el)) {
      return 0;
    }
    setNativeValue(el, value);
    return 1;
  };

  return {
    request(form) {
      if (pending && live(pending)) {
        return false;
      }
      const fields: CardFillFields = {
        cardholder_name: form.cardholderName !== undefined,
        number: form.number !== undefined,
        exp_month: form.exp !== undefined || form.expMonth !== undefined,
        exp_year: form.exp !== undefined || form.expYear !== undefined,
        code: form.code !== undefined,
      };
      if (
        !fields.cardholder_name &&
        !fields.number &&
        !fields.exp_month &&
        !fields.exp_year &&
        !fields.code
      ) {
        return false;
      }
      const created: PendingCard = {
        nonce: randomNonce(),
        origin: origin(),
        createdAt: now(),
      };
      if (form.cardholderName) {
        created.cardholderName = form.cardholderName;
      }
      if (form.number) {
        created.number = form.number;
      }
      if (form.exp) {
        created.exp = form.exp;
      }
      if (form.expMonth) {
        created.expMonth = form.expMonth;
      }
      if (form.expYear) {
        created.expYear = form.expYear;
      }
      if (form.code) {
        created.code = form.code;
      }
      pending = created;
      deps.send({ kind: "card_fill_request", nonce: created.nonce, fields, path: path() });
      return true;
    },

    applyResult(message) {
      const p = claim(message.nonce);
      if (!p) {
        return { claimed: false, filled: 0 };
      }
      let filled = 0;
      filled += writeInput(p.cardholderName, message.cardholder_name);

      if (p.number && message.number !== null && visible(p.number)) {
        const cleaned = message.number.replace(/[\s-]+/g, "");
        setNativeValue(p.number, cleaned);
        filled += 1;
      }

      const month = normalizeMonth(message.exp_month);
      const year = normalizeYear(message.exp_year);

      if (p.exp && month !== null && year !== null && visible(p.exp)) {
        setNativeValue(p.exp, formatCombinedExpiry(p.exp, month, year));
        filled += 1;
      }

      if (p.expMonth && month !== null && visible(p.expMonth)) {
        if (p.expMonth instanceof HTMLSelectElement) {
          if (selectMonthOption(p.expMonth, month)) {
            filled += 1;
          }
        } else {
          const text = p.expMonth.maxLength === 1 ? String(month) : String(month).padStart(2, "0");
          setNativeValue(p.expMonth, text);
          filled += 1;
        }
      }

      if (p.expYear && year !== null && visible(p.expYear)) {
        if (p.expYear instanceof HTMLSelectElement) {
          if (selectYearOption(p.expYear, year)) {
            filled += 1;
          }
        } else {
          const text = p.expYear.maxLength === 2 ? year.slice(-2) : year;
          setNativeValue(p.expYear, text);
          filled += 1;
        }
      }

      filled += writeInput(p.code, message.code);
      return { claimed: true, filled };
    },

    applyError(message) {
      return claim(message.nonce) !== null;
    },

    cancel(nonce) {
      if (!pending || (nonce !== undefined && pending.nonce !== nonce)) {
        return false;
      }
      pending = null;
      return true;
    },

    isPending() {
      return pending !== null && live(pending);
    },
  };
}
