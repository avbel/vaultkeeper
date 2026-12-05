import { isCardFormField, type CardForm } from "./card-detect.ts";
import type { CardFiller } from "./card-fill.ts";
import type { LoginForm } from "./detect.ts";
import { composedContains } from "./dom.ts";
import type { Filler } from "./fill.ts";
import { TOAST } from "./toast-text.ts";

export interface BeginDeps {
  rescan: () => LoginForm[];
  rescanCards?: () => CardForm[];
  active: () => Element | null;
  filler: Pick<Filler, "request" | "isPending">;
  cardFiller?: Pick<CardFiller, "request" | "isPending">;
  toast: (text: string) => void;
}

export interface BeginCardDeps {
  rescanCards: () => CardForm[];
  active: () => Element | null;
  cardFiller: Pick<CardFiller, "request" | "isPending">;
  toast: (text: string) => void;
}

// Returns whether a card fill is under way: a request was started or one is already in flight.
export function beginCardFill(deps: BeginCardDeps): boolean {
  const cards = deps.rescanCards();
  const active = deps.active();
  const target =
    (active && cards.find((f) => composedContains(f.container, active))) ||
    cards.find((f) => f.number) ||
    cards[0];
  if (!target) {
    deps.toast(TOAST.noCardForm);
    return false;
  }
  if (deps.cardFiller.isPending()) {
    return true;
  }
  const started = deps.cardFiller.request(target);
  if (!started) {
    deps.toast(TOAST.noCardForm);
  }
  return started;
}

// Returns whether a fill is under way: a request was started or one is already in flight.
export function beginFill(deps: BeginDeps, choose: boolean): boolean {
  const forms = deps.rescan();
  const active = deps.active();
  const activeLogin = active ? forms.find((f) => composedContains(f.container, active)) : undefined;

  if (!choose && deps.rescanCards && deps.cardFiller) {
    const cards = deps.rescanCards();
    const activeCardField = active ? cards.find((f) => isCardFormField(f, active)) : undefined;
    const activeCardContainer =
      !activeLogin && active ? cards.find((f) => composedContains(f.container, active)) : undefined;
    const cardTarget =
      activeCardField ??
      activeCardContainer ??
      (!activeLogin && forms.length === 0 ? (cards.find((f) => f.number) ?? cards[0]) : undefined);
    if (cardTarget) {
      if (deps.cardFiller.isPending()) {
        return true;
      }
      const started = deps.cardFiller.request(cardTarget);
      if (!started) {
        deps.toast(TOAST.noCardForm);
      }
      return started;
    }
  }

  const target = activeLogin || forms.find((f) => f.password) || forms[0];
  if (!target) {
    deps.toast(TOAST.noForm);
    return false;
  }
  if (deps.filler.isPending()) {
    return true;
  }
  const started = deps.filler.request(target, choose);
  if (!started) {
    deps.toast(TOAST.noForm);
  }
  return started;
}
