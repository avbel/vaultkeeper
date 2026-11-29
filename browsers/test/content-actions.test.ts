// @vitest-environment jsdom
import { beforeEach, describe, expect, test, vi } from "vite-plus/test";
import {
  iconAction,
  startNewAccount,
  type ActionDeps,
  type IconAction,
} from "../src/content/actions.ts";
import type { GenerateRequest } from "../src/content/generate.ts";
import { detect, input, render } from "./content-dom.ts";

function deps(filled = new Map<HTMLInputElement, string>(), request: GenerateRequest = "sent") {
  return {
    fill: vi.fn<ActionDeps["fill"]>(),
    generate: vi.fn<ActionDeps["generate"]>(() => request),
    cancelFill: vi.fn<ActionDeps["cancelFill"]>(),
    filledValue: (el: HTMLInputElement) => filled.get(el),
    clear: vi.fn<ActionDeps["clear"]>((el) => {
      el.value = "";
    }),
    toast: vi.fn<ActionDeps["toast"]>(),
  };
}

function choicesOf(action: IconAction | undefined) {
  if (!action || !("choices" in action)) {
    throw new Error("expected a menu");
  }
  return action.choices;
}

const CONTABO = `<form><input id="u" type="email" autocomplete="email">
  <input id="p" name="sign-up-password" type="password" autocomplete="off">
  <button type="submit">Next</button></form>`;

beforeEach(() => {
  document.body.innerHTML = "";
});

describe("iconAction", () => {
  test("a clear login form fills on the click", () => {
    render(
      `<form><input id="u" type="email"><input id="p" type="password"><button>Log in</button></form>`,
    );
    const [form] = detect();
    const d = deps();
    const action = iconAction(form!, input("#p"), d);
    if (!action || !("run" in action)) {
      throw new Error("expected a one-click fill");
    }
    action.run();
    expect(d.fill).toHaveBeenCalledWith(form);
  });

  test("a guessed login offers a fill first, then a new account", () => {
    render(
      `<form><input id="u" type="email"><input id="p" type="password"><button>Continue</button><button>Create account</button></form>`,
    );
    const [form] = detect();
    const d = deps();
    const choices = choicesOf(iconAction(form!, input("#u"), d));
    expect(choices.map((c) => c.text)).toEqual([
      "Fill a saved login",
      "New account: use a strong password",
    ]);
    choices[1]!.onChoose();
    expect(d.generate).toHaveBeenCalledWith(
      { username: input("#u"), newPasswords: [input("#p")], container: form!.container },
      input("#p"),
    );
    choices[0]!.onChoose();
    expect(d.fill).toHaveBeenCalledWith({
      username: input("#u"),
      password: input("#p"),
      newPasswords: [],
      container: form!.container,
    });
  });

  test("Contabo's sign-up offers a new account first and a fill that reads the field as the password", () => {
    render(CONTABO);
    const [form] = detect();
    const d = deps();
    for (const field of ["#u", "#p"]) {
      const choices = choicesOf(iconAction(form!, input(field), d));
      expect(choices.map((c) => c.text)).toEqual([
        "New account: use a strong password",
        "Fill a saved login",
      ]);
      choices[0]!.onChoose();
      expect(d.generate).toHaveBeenLastCalledWith(
        { username: input("#u"), newPasswords: [input("#p")], container: form!.container },
        input("#p"),
      );
      choices[1]!.onChoose();
      expect(d.fill).toHaveBeenLastCalledWith({
        username: input("#u"),
        password: input("#p"),
        newPasswords: [],
        container: form!.container,
      });
    }
  });

  test("a field tagged new-password is never offered a fill", () => {
    render(
      `<form><input id="u" type="email"><input id="p" type="password" autocomplete="new-password"><button>Create account</button></form>`,
    );
    const [form] = detect();
    const choices = choicesOf(iconAction(form!, input("#p"), deps()));
    expect(choices.map((c) => c.text)).toEqual(["Use a strong password"]);
  });

  test("a field too short for a strong password gets no new-account menu", () => {
    render(
      `<form><input id="u" type="email"><input id="p" name="sign-up-pin" maxlength="4" type="password"><button>Next</button></form>`,
    );
    const [form] = detect();
    expect(form?.guessed).toBe(true);
    expect(iconAction(form!, input("#u"), deps())).toMatchObject({
      label: "Fill with Vaultkeeper",
    });
  });

  test("a sign-up with a confirmation field only offers a strong password", () => {
    render(
      `<form><input id="u" type="email"><input id="a" type="password"><input id="b" type="password"></form>`,
    );
    const [form] = detect();
    const d = deps();
    expect(iconAction(form!, input("#u"), d)).toMatchObject({ label: "Fill with Vaultkeeper" });
    const choices = choicesOf(iconAction(form!, input("#b"), d));
    expect(choices.map((c) => c.text)).toEqual(["Use a strong password"]);
    choices[0]!.onChoose();
    expect(d.generate).toHaveBeenCalledWith(form, input("#b"));
  });

  test("a too-short answer from the generator is shown", () => {
    render(
      `<form><input id="u" type="email"><input id="a" type="password"><input id="b" type="password"></form>`,
    );
    const [form] = detect();
    const d = deps(new Map(), "too_short");
    choicesOf(iconAction(form!, input("#a"), d))[0]!.onChoose();
    expect(d.toast).toHaveBeenCalledWith("This field is too short for a strong password");
  });
});

describe("startNewAccount", () => {
  const signUpOf = () => {
    const [form] = detect();
    return { username: input("#u"), newPasswords: [input("#p")], container: form!.container };
  };

  test("clears the username Vaultkeeper filled, drops a pending fill and generates", () => {
    render(CONTABO);
    input("#u").value = "old@example.com";
    const d = deps(new Map([[input("#u"), "old@example.com"]]));
    startNewAccount(d, signUpOf());
    expect(d.generate).toHaveBeenCalledWith(signUpOf(), input("#p"));
    expect(d.cancelFill).toHaveBeenCalledOnce();
    expect(input("#u").value).toBe("");
    expect(document.activeElement).toBe(input("#u"));
  });

  test("keeps a username the user typed or changed", () => {
    render(CONTABO);
    input("#u").value = "new@example.com";
    const d = deps(new Map([[input("#u"), "old@example.com"]]));
    startNewAccount(d, signUpOf());
    expect(d.clear).not.toHaveBeenCalled();
    expect(input("#u").value).toBe("new@example.com");
  });

  test("leaves the form alone when no password is generated", () => {
    render(CONTABO);
    input("#u").value = "old@example.com";
    for (const request of ["too_short", "pending"] as const) {
      const d = deps(new Map([[input("#u"), "old@example.com"]]), request);
      startNewAccount(d, signUpOf());
      expect(d.clear).not.toHaveBeenCalled();
      expect(d.cancelFill).not.toHaveBeenCalled();
    }
    expect(input("#u").value).toBe("old@example.com");
  });
});
