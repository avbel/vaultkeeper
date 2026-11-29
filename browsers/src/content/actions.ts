import type { LoginForm } from "./detect.ts";
import { MIN_STRONG_LENGTH, type GenerateRequest } from "./generate.ts";
import type { MenuChoice } from "./icon.ts";
import { MENU, TOAST } from "./toast-text.ts";

export interface ActionDeps {
  fill: (form: LoginForm) => void;
  generate: (form: LoginForm, anchor: HTMLInputElement) => GenerateRequest;
  /** Drops a fill still waiting for its answer, so it cannot land over the new password. */
  cancelFill: () => void;
  /** The value Vaultkeeper last filled into `el`, if it did. */
  filledValue: (el: HTMLInputElement) => string | undefined;
  clear: (el: HTMLInputElement) => void;
  toast: (text: string) => void;
}

export type IconAction =
  | { label: string; run: () => void }
  | { label: string; choices: MenuChoice[] };

function asSignUp(form: LoginForm, password: HTMLInputElement): LoginForm {
  const signUp: LoginForm = { newPasswords: [password], container: form.container };
  if (form.username) {
    signUp.username = form.username;
  }
  return signUp;
}

function asLogin(form: LoginForm, password: HTMLInputElement): LoginForm {
  const login: LoginForm = { password, newPasswords: [], container: form.container };
  if (form.username) {
    login.username = form.username;
  }
  return login;
}

function canHoldStrongPassword(el: HTMLInputElement): boolean {
  return el.maxLength < 0 || el.maxLength >= MIN_STRONG_LENGTH;
}

const generateOrToast = (
  deps: ActionDeps,
  form: LoginForm,
  anchor: HTMLInputElement,
): GenerateRequest => {
  const request = deps.generate(form, anchor);
  if (request === "too_short") {
    deps.toast(TOAST.fieldTooShort);
  }
  return request;
};

// The login filled a moment ago is the account the user already has. Its username left in the
// field would be saved with the new password and offer to overwrite that login's password.
export function startNewAccount(deps: ActionDeps, signUp: LoginForm): void {
  const [password] = signUp.newPasswords;
  if (!password || generateOrToast(deps, signUp, password) !== "sent") {
    return;
  }
  deps.cancelFill();
  const username = signUp.username;
  if (username && deps.filledValue(username) === username.value) {
    deps.clear(username);
    username.focus();
  }
}

// Wherever detection only guessed, the icon offers both instead of acting at once.
export function iconAction(
  form: LoginForm,
  el: HTMLInputElement,
  deps: ActionDeps,
): IconAction | undefined {
  const isLoginField = form.username === el || form.password === el;
  const [lone, ...others] = form.newPasswords;
  const loneNew = !form.password && lone !== undefined && others.length === 0 ? lone : undefined;
  const guessedPassword = form.guessed ? (form.password ?? loneNew) : undefined;
  const onGuessedForm = guessedPassword && (form.username === el || guessedPassword === el);
  if (onGuessedForm && canHoldStrongPassword(guessedPassword)) {
    const login = asLogin(form, guessedPassword);
    const signUp = asSignUp(form, guessedPassword);
    const fill: MenuChoice = { text: MENU.fill, onChoose: () => deps.fill(login) };
    const create: MenuChoice = {
      text: MENU.newAccount,
      onChoose: () => startNewAccount(deps, signUp),
    };
    return {
      label: MENU.chooseLabel,
      choices: form.password ? [fill, create] : [create, fill],
    };
  }
  if (isLoginField) {
    return { label: MENU.fillLabel, run: () => deps.fill(form) };
  }
  if (form.newPasswords.includes(el)) {
    const choose = (): void => {
      generateOrToast(deps, form, el);
    };
    return { label: MENU.generateLabel, choices: [{ text: MENU.generate, onChoose: choose }] };
  }
  return undefined;
}
