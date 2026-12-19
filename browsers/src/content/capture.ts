import type { LoginForm } from "./detect.ts";
import { composedContains, eventTarget, isInput } from "./dom.ts";
import { applyInput, type TextRange } from "./typed-text.ts";

export interface SaveCandidate {
  username: string;
  password: string;
  candidate: "login" | "change";
  has_current: boolean;
  path: string;
}

export interface CaptureDeps {
  forms: () => LoginForm[];
  rescan: () => LoginForm[];
  emit: (candidate: SaveCandidate) => void;
  isTrusted?: (event: Event) => boolean;
  path?: () => string;
  now?: () => number;
}

export interface Capture {
  /**
   * Vaultkeeper wrote `value` into `el`. Edits are followed from there only if the field still
   * holds it: a page that rewrote it in a change listener has made it text the user never saw.
   */
  markFilled: (el: HTMLInputElement, value: string) => void;
  /** Vaultkeeper put `value` in `fields`: it counts as typed, so the submit offers to save it. */
  markGenerated: (form: LoginForm, fields: HTMLInputElement[], value: string) => void;
  refresh: (forms: LoginForm[]) => void;
  dispose: () => void;
}

const SUBMIT_TEXT =
  /log ?in|sign ?in|sign ?up|register|create account|join|continue|next|submit|change|update|save/i;
const MAX_SUBMIT_TEXT = 40;
const MAX_USERNAME = 512;
const MAX_PASSWORD = 4096;
const SUBMIT_INTENT_MS = 2_000;
const INTERACTION_MS = 30_000;

function passwordFields(form: LoginForm): HTMLInputElement[] {
  return [...(form.password ? [form.password] : []), ...form.newPasswords];
}

function isSubmitLike(el: Element): boolean {
  if (el.localName === "input") {
    return (el as HTMLInputElement).type === "submit";
  }
  if (el.localName === "button" && (el as HTMLButtonElement).type === "submit") {
    return true;
  }
  const text = el.textContent ?? "";
  return text.length <= MAX_SUBMIT_TEXT && SUBMIT_TEXT.test(text);
}

export function createCapture(deps: CaptureDeps, doc: Document = document): Capture {
  const trusted = deps.isTrusted ?? ((event: Event) => event.isTrusted);
  const path = deps.path ?? (() => location.pathname);
  const now = deps.now ?? (() => Date.now());
  const model = new Map<HTMLInputElement, string | null>();
  // What Vaultkeeper put in a field: the model starts there so an edit of it can be followed, but
  // a field still holding it is not something the user typed.
  const filled = new WeakMap<HTMLInputElement, string>();
  const selections = new WeakMap<HTMLInputElement, TextRange>();
  const submitIntent = new WeakMap<Element, number>();
  const interaction = new WeakMap<Element, number>();
  const emitted = new WeakSet<Element>();
  const watched = new WeakSet<Element>();
  const rescanned = new WeakSet<Element>();
  const generated = new WeakMap<Element, { value: string; fields: HTMLInputElement[] }>();
  let known: LoginForm[] = [];
  let lastUsername = "";

  const typedBy = (el: HTMLInputElement): string | undefined => {
    const text = model.get(el);
    return text && el.value === text && text !== filled.get(el) ? text : undefined;
  };

  const recent = (map: WeakMap<Element, number>, form: LoginForm, limit: number): boolean => {
    const at = map.get(form.container);
    return at !== undefined && now() - at < limit;
  };

  // While the generated value is still what the fields hold, it is the password to save. A
  // new-password field it was not put into but that holds text is the current password of a
  // form that named neither field. A "current" field it was put into ("New account" on a form
  // that looked like a login) holds the new password instead.
  const generatedCandidate = (form: LoginForm): SaveCandidate | null => {
    const mark = generated.get(form.container);
    if (!mark || !mark.fields.every((el) => typedBy(el) === mark.value)) {
      return null;
    }
    const kept = form.newPasswords.some((el) => !mark.fields.includes(el) && el.value !== "");
    const hasCurrent =
      (form.password !== undefined && !mark.fields.includes(form.password)) || kept;
    // An emptied username field is the user's answer for a new account: the remembered one may
    // be the existing login's, and with it the app would offer to overwrite that login.
    return {
      username: form.username ? form.username.value : lastUsername,
      password: mark.value,
      candidate: mark.fields.length >= 2 || hasCurrent ? "change" : "login",
      has_current: hasCurrent,
      path: path(),
    };
  };

  const candidateFor = (form: LoginForm): SaveCandidate | null => {
    const fromGenerator = generatedCandidate(form);
    if (fromGenerator) {
      return fromGenerator.username.length > MAX_USERNAME ? null : fromGenerator;
    }
    const username = form.username?.value || lastUsername;
    const values = form.newPasswords.map(typedBy).filter((v): v is string => !!v);
    let password: string | undefined;
    let candidate: SaveCandidate["candidate"] = "login";
    if (values.length >= 2 && values.every((v) => v === values[0])) {
      password = values[0];
      candidate = "change";
    } else if (form.password) {
      password = typedBy(form.password);
    } else if (form.newPasswords.length === 1) {
      password = values[0];
    }
    if (!password || password.length > MAX_PASSWORD || username.length > MAX_USERNAME) {
      return null;
    }
    return {
      username,
      password,
      candidate,
      has_current: form.password !== undefined,
      path: path(),
    };
  };

  const emitFor = (form: LoginForm): void => {
    if (form.username?.value) {
      lastUsername = form.username.value;
    }
    if (emitted.has(form.container)) {
      return;
    }
    const candidate = candidateFor(form);
    if (!candidate) {
      return;
    }
    emitted.add(form.container);
    deps.emit(candidate);
    generated.delete(form.container);
  };

  // A full scan per keystroke in every search box would be too slow; a field that turns into
  // part of a login form later is picked up by the page's own rescan.
  const formOf = (el: Element): LoginForm | undefined => {
    const match = (forms: LoginForm[]) => forms.find((f) => composedContains(f.container, el));
    const found = match(deps.forms());
    if (found || rescanned.has(el)) {
      return found;
    }
    rescanned.add(el);
    return match(deps.rescan());
  };

  const touch = (map: WeakMap<Element, number>, form: LoginForm): void => {
    map.set(form.container, now());
  };

  const watch = (form: LoginForm): void => {
    if (form.container.localName !== "form" || watched.has(form.container)) {
      return;
    }
    watched.add(form.container);
    form.container.addEventListener("submit", () => {
      const current = known.find((f) => f.container === form.container);
      if (current && recent(submitIntent, current, SUBMIT_INTENT_MS)) {
        emitFor(current);
      }
    });
  };

  const onBeforeInput = (event: Event): void => {
    const el = eventTarget(event);
    if (!trusted(event) || !isInput(el)) {
      return;
    }
    const { selectionStart: start, selectionEnd: end } = el;
    if (start === null || end === null) {
      selections.delete(el);
    } else {
      selections.set(el, { start, end });
    }
  };

  const onInput = (event: Event): void => {
    const el = eventTarget(event);
    if (!trusted(event) || !isInput(el)) {
      return;
    }
    const form = formOf(el);
    if (!form) {
      return;
    }
    touch(interaction, form);
    if (passwordFields(form).includes(el)) {
      const next = applyInput(model.get(el), event, el.value, selections.get(el));
      model.set(el, next);
      if (next === "") {
        filled.delete(el);
      }
      selections.delete(el);
      emitted.delete(form.container);
    } else if (form.username === el) {
      lastUsername = el.value;
    }
  };

  const onKeydown = (event: Event): void => {
    const el = eventTarget(event);
    if (!trusted(event) || !el) {
      return;
    }
    const form = deps.forms().find((f) => composedContains(f.container, el));
    if (!form) {
      return;
    }
    touch(interaction, form);
    if ((event as KeyboardEvent).key !== "Enter") {
      return;
    }
    touch(submitIntent, form);
    const usernameOnly = form.username === el && passwordFields(form).length === 0;
    if (isInput(el) && (passwordFields(form).includes(el) || usernameOnly)) {
      emitFor(form);
    }
  };

  const onClick = (event: Event): void => {
    const el = eventTarget(event);
    if (!trusted(event) || !el) {
      return;
    }
    const form = deps.forms().find((f) => composedContains(f.container, el));
    if (!form) {
      return;
    }
    touch(interaction, form);
    const control = el.closest("button, input, [role=button]");
    if (control && isSubmitLike(control)) {
      touch(submitIntent, form);
      emitFor(form);
    }
  };

  const onPageHide = (): void => {
    for (const form of known) {
      if (recent(interaction, form, INTERACTION_MS)) {
        emitFor(form);
      }
    }
  };

  doc.addEventListener("beforeinput", onBeforeInput, true);
  doc.addEventListener("input", onInput, true);
  doc.addEventListener("keydown", onKeydown, true);
  doc.addEventListener("click", onClick, true);
  doc.defaultView?.addEventListener("pagehide", onPageHide);

  const refresh = (forms: LoginForm[]): void => {
    for (const form of known) {
      const removed = passwordFields(form).some((el) => model.has(el) && !el.isConnected);
      if (removed && recent(interaction, form, INTERACTION_MS)) {
        emitFor(form);
      }
    }
    // Text the field no longer holds can never be saved; keeping it would only hold on to a
    // password the page already cleared, and garble whatever the user types next.
    for (const [el, text] of model) {
      if (!el.isConnected || (text !== null && el.value !== text)) {
        model.delete(el);
        filled.delete(el);
      }
    }
    for (const form of forms) {
      const mark = generated.get(form.container);
      if (mark && !mark.fields.every((el) => el.value === mark.value)) {
        generated.delete(form.container);
      }
    }
    known = forms;
    forms.forEach(watch);
  };

  refresh(deps.forms());

  return {
    markFilled(el, value) {
      selections.delete(el);
      if (el.value !== value) {
        model.set(el, null);
        filled.delete(el);
        return;
      }
      model.set(el, value);
      filled.set(el, value);
    },
    // The menu click happened outside the form, so it is counted as interaction here: a page
    // that moves on without a submit still offers the save on pagehide.
    markGenerated(form, fields, value) {
      for (const el of fields) {
        model.set(el, value);
        filled.delete(el);
      }
      generated.set(form.container, { value, fields });
      touch(interaction, form);
      emitted.delete(form.container);
    },
    refresh,
    dispose() {
      doc.removeEventListener("beforeinput", onBeforeInput, true);
      doc.removeEventListener("input", onInput, true);
      doc.removeEventListener("keydown", onKeydown, true);
      doc.removeEventListener("click", onClick, true);
      doc.defaultView?.removeEventListener("pagehide", onPageHide);
    },
  };
}
