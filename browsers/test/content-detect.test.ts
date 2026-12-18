// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, test } from "vite-plus/test";
import { findLoginForms, isVisible } from "../src/content/detect.ts";
import { detect, input, render } from "./content-dom.ts";

beforeEach(() => {
  document.body.innerHTML = "";
});

describe("findLoginForms", () => {
  test("simple form", () => {
    render(
      `<form id="f"><input name="email" type="email"><input type="password"><button>Log in</button></form>`,
    );
    const [form, ...rest] = detect();
    expect(rest).toHaveLength(0);
    expect(form?.username).toBe(input("[name=email]"));
    expect(form?.password).toBe(input("[type=password]"));
    expect(form?.newPasswords).toEqual([]);
    expect(form?.container).toBe(document.getElementById("f"));
  });

  test("no form element", () => {
    render(
      `<div id="box"><div><input type="text" id="u"></div><input type="password" id="p"></div><input type="text" id="search">`,
    );
    const [form] = detect();
    expect(form?.username).toBe(input("#u"));
    expect(form?.password).toBe(input("#p"));
    expect(form?.container).toBe(document.getElementById("box"));
  });

  test("username-only step", () => {
    render(`<form><input name="identifier"><button type="submit">Next</button></form>`);
    const [form, ...rest] = detect();
    expect(rest).toHaveLength(0);
    expect(form?.username).toBe(input("[name=identifier]"));
    expect(form?.password).toBeUndefined();
  });

  test("username-only step in a form without a submit control", () => {
    render(`<form><input name="identifier"></form>`);
    expect(detect()[0]?.username).toBe(input("[name=identifier]"));
  });

  test("Google-style identifier step: no form, role=button Next", () => {
    render(
      `<div id="card"><div id="field"><input type="email" id="identifierId" name="identifier" autocomplete="username"></div><div><div role="button" id="next">Next</div></div></div>`,
    );
    const [form, ...rest] = detect();
    expect(rest).toHaveLength(0);
    expect(form?.username).toBe(input("#identifierId"));
    expect(form?.password).toBeUndefined();
    expect(form?.container).toBe(document.getElementById("card"));
  });

  test("identifier step with a button[type=button] control", () => {
    render(
      `<div id="card"><input type="email" id="e" autocomplete="username"><button type="button">Next</button></div>`,
    );
    expect(detect()[0]?.container).toBe(document.getElementById("card"));
  });

  test("Google-style password step has a password and no username", () => {
    render(
      `<div id="card"><input type="password" name="Passwd"><div role="button">Next</div></div><input type="email" id="gone" style="display: none">`,
    );
    const [form, ...rest] = detect();
    expect(rest).toHaveLength(0);
    expect(form?.password).toBe(input("[name=Passwd]"));
    expect(form?.username).toBeUndefined();
  });

  test("a username field inside a password form is not counted twice", () => {
    render(
      `<div><input type="email" autocomplete="username"><input type="password"><button type="button">Go</button></div>`,
    );
    expect(detect()).toHaveLength(1);
  });

  test("a step container never swallows a whole page section", () => {
    render(
      `<section id="page"><input id="a"><input id="b"><input id="c"><input id="d"><div id="step"><input type="email" id="e" autocomplete="username"></div><button type="button">Send</button></section>`,
    );
    const step = detect().find((f) => f.username === input("#e"));
    expect(step?.container).toBe(document.getElementById("step"));
  });

  test("signup with two password fields has only new passwords", () => {
    render(
      `<form><input type="email"><input type="password" id="a"><input type="password" id="b"></form>`,
    );
    const [form] = detect();
    expect(form?.password).toBeUndefined();
    expect(form?.newPasswords).toEqual([input("#a"), input("#b")]);
    expect(form?.username).toBe(input("[type=email]"));
  });

  test("current password stays current in a three-field change form", () => {
    render(
      `<form><input type="password" id="old"><input type="password" id="a"><input type="password" id="b"></form>`,
    );
    const [form] = detect();
    expect(form?.password).toBe(input("#old"));
    expect(form?.newPasswords).toEqual([input("#a"), input("#b")]);
  });

  test("autocomplete new-password marks a lone field as new", () => {
    render(`<form><input type="text"><input type="password" autocomplete="new-password"></form>`);
    const [form] = detect();
    expect(form?.password).toBeUndefined();
    expect(form?.newPasswords).toHaveLength(1);
  });

  test("lone new-password field in a sign-in form is the current password", () => {
    render(
      `<form autocomplete="off" id="x-signin-form">
        <input id="u" type="text" name="subject" aria-label="Username or email">
        <input id="p" type="password" autocomplete="new-password" name="password">
        <button type="button" aria-label="Show password"></button>
        <button type="submit" id="x-signin-button" disabled>Sign In</button>
      </form>`,
    );
    const [form] = detect();
    expect(form?.username).toBe(input("#u"));
    expect(form?.password).toBe(input("#p"));
    expect(form?.newPasswords).toEqual([]);
  });

  test("sign-in submit text alone marks a lone new-password field as current", () => {
    render(
      `<form><input type="text"><input id="p" type="password" autocomplete="new-password"><button>Log in</button></form>`,
    );
    expect(detect()[0]?.password).toBe(input("#p"));
  });

  test("new-password field in a sign-up form stays new despite a sign-in link", () => {
    render(
      `<form id="signup"><input type="text"><input type="password" autocomplete="new-password"><button>Create account</button><a href="/signin">Sign in</a></form>`,
    );
    const [form] = detect();
    expect(form?.password).toBeUndefined();
    expect(form?.newPasswords).toHaveLength(1);
  });

  test("a lone password field in a form that submits with sign-up wording is new", () => {
    render(
      `<form action="/users"><input type="email"><input id="p" type="password"><button>Create account</button></form>`,
    );
    const [form] = detect();
    expect(form?.password).toBeUndefined();
    expect(form?.newPasswords).toEqual([input("#p")]);
  });

  test("sign-up wording only in the form's action keeps a lone password current", () => {
    render(
      `<form action="/session/create"><input type="email"><input id="p" type="password"><button>Continue</button></form>`,
    );
    expect(detect()[0]?.password).toBe(input("#p"));
  });

  test("a secondary sign-up button beside a login's Continue keeps the password current", () => {
    render(
      `<form><input type="email"><input id="p" type="password"><button>Continue</button><button>Create account</button></form>`,
    );
    expect(detect()[0]?.password).toBe(input("#p"));
  });

  test("outside a form only an explicit submit control can mark a sign-up", () => {
    render(
      `<div><input type="email"><input id="p" type="password"><button type="button">Join</button></div>`,
    );
    expect(detect()[0]?.password).toBe(input("#p"));
  });

  test("Contabo's registration form: a lone password named for sign-up is new, as a guess", () => {
    render(
      `<form><input autocomplete="email" id="email" name="email" type="email">
        <button type="button">Generate new password</button>
        <input autocomplete="off" id="sign-up-password" name="sign-up-password" type="password">
        <button id="register-submit" type="submit">Next</button></form>`,
    );
    const [form] = detect();
    expect(form?.username).toBe(input("#email"));
    expect(form?.password).toBeUndefined();
    expect(form?.newPasswords).toEqual([input("#sign-up-password")]);
    expect(form?.guessed).toBe(true);
  });

  test("a label asking to create a password marks a lone field as new", () => {
    render(
      `<form><input type="email"><label for="p">Create a password</label><input id="p" type="password"><button>Next</button></form>`,
    );
    expect(detect()[0]?.newPasswords).toEqual([input("#p")]);
  });

  test("a bare create in a label does not mark a lone field as new", () => {
    render(
      `<form><input type="email"><label for="p">Password (<a href="/new">create one</a>)</label><input id="p" type="password"><button>Continue</button></form>`,
    );
    expect(detect()[0]?.password).toBe(input("#p"));
  });

  test("a registered_password field is a login's", () => {
    render(
      `<form><input type="email"><input id="p" name="registered_password" type="password"><button>Log in</button><button>Create account</button></form>`,
    );
    const [form] = detect();
    expect(form?.password).toBe(input("#p"));
    expect(form?.guessed).toBeUndefined();
  });

  test("a sign-in submit keeps a lone field named for sign-up current", () => {
    render(
      `<form><input type="email"><input id="p" name="new_password" type="password"><button>Log in</button></form>`,
    );
    expect(detect()[0]?.password).toBe(input("#p"));
  });

  test("a sign-in submit keeps a field named for sign-up current without a username", () => {
    render(
      `<form><input id="p" name="signup-password" type="password"><button>Sign in</button></form>`,
    );
    expect(detect()[0]?.password).toBe(input("#p"));
  });

  test("current-password beats a field name that says new", () => {
    render(
      `<form><input type="email"><input id="p" name="signup-pass" type="password" autocomplete="current-password"><button>Next</button></form>`,
    );
    expect(detect()[0]?.password).toBe(input("#p"));
  });

  test("a lone new-password token is not a guess", () => {
    render(
      `<form><input type="email"><input id="p" name="sign-up-password" type="password" autocomplete="new-password"><button>Next</button></form>`,
    );
    const [form] = detect();
    expect(form?.newPasswords).toEqual([input("#p")]);
    expect(form?.guessed).toBeUndefined();
  });

  describe("page path and title", () => {
    afterEach(() => {
      history.replaceState(null, "", "/");
      document.title = "";
    });

    test("a registration page keeps the password a login's but marks the form a guess", () => {
      history.replaceState(null, "", "/en/register/email/");
      render(
        `<form><input type="email"><input id="p" type="password"><button>Next</button></form>`,
      );
      const [form] = detect();
      expect(form?.password).toBe(input("#p"));
      expect(form?.guessed).toBe(true);
    });

    test("a login on a page titled for registration is still a login", () => {
      document.title = "Course Registration | State University";
      render(
        `<form action="/auth"><input name="user"><input id="p" type="password"><button>Submit</button></form>`,
      );
      const [form] = detect();
      expect(form?.password).toBe(input("#p"));
      expect(form?.newPasswords).toEqual([]);
    });

    test("a sign-up title with an article still counts", () => {
      document.title = "Create an account | Example";
      render(
        `<form><input type="email"><input id="p" type="password"><button>Next</button></form>`,
      );
      expect(detect()[0]?.guessed).toBe(true);
    });

    test("a page that also says sign in is not a guess", () => {
      document.title = "Sign in or create account";
      render(
        `<form><input type="email"><input id="p" type="password"><button>Next</button></form>`,
      );
      const [form] = detect();
      expect(form?.password).toBe(input("#p"));
      expect(form?.guessed).toBeUndefined();
    });

    test("sign-in wording in the form beats a registration path", () => {
      history.replaceState(null, "", "/register/");
      render(
        `<form><input type="email"><input id="p" type="password"><button>Sign in</button></form>`,
      );
      const [form] = detect();
      expect(form?.password).toBe(input("#p"));
      expect(form?.guessed).toBeUndefined();
    });
  });

  test("a Continue login with no sign-up hint fills on one click", () => {
    render(
      `<form><input type="email"><input id="p" type="password"><button>Continue</button></form>`,
    );
    const [form] = detect();
    expect(form?.password).toBe(input("#p"));
    expect(form?.guessed).toBeUndefined();
  });

  test("a Continue login beside a Create account button is a guess", () => {
    render(
      `<form><input type="email"><input id="p" type="password"><button>Continue</button><button>Create account</button></form>`,
    );
    const [form] = detect();
    expect(form?.password).toBe(input("#p"));
    expect(form?.guessed).toBe(true);
  });

  test("a Log in submit wins over a secondary sign-up button and a create action", () => {
    render(
      `<form id="a" action="/session/create"><input type="email"><input type="password"><button>Log in</button></form>
       <form id="b"><input type="email"><input type="password"><button type="submit">Log in</button><button>Create account</button></form>
       <form id="c"><input type="email"><input type="password" autocomplete="new-password"><button type="submit">Log in</button><button>Create account</button></form>`,
    );
    const forms = detect();
    expect(forms.map((f) => f.guessed)).toEqual([undefined, undefined, undefined]);
    expect(forms.map((f) => f.newPasswords.length)).toEqual([0, 0, 0]);
  });

  test("a current-password token or a missing username is never a guess", () => {
    render(
      `<form id="b"><input type="email"><input type="password" autocomplete="current-password"><button>Continue</button><button>Create account</button></form>
       <form id="c"><input type="password"><button>Continue</button><button>Create account</button></form>`,
    );
    expect(detect().map((f) => f.guessed)).toEqual([undefined, undefined]);
  });

  test("placeholder-only identifier step on a login page (Temu)", () => {
    history.replaceState(null, "", "/login.html");
    try {
      render(
        `<div><input type="text" id="u" placeholder="Email or phone number"><button>Continue</button></div>`,
      );
      expect(detect()[0]?.username).toBe(input("#u"));
    } finally {
      history.replaceState(null, "", "/");
    }
  });

  test("placeholder-only identifier step beside a not-yet-shown password", () => {
    render(
      `<form><input type="text" id="u" aria-label="Email or mobile number"><input type="password" style="display: none"><button>Next</button></form>`,
    );
    expect(detect()[0]?.username).toBe(input("#u"));
  });

  test("labelled identifier step with sign-in wording", () => {
    render(
      `<form id="signin"><label for="u">Phone or email</label><input type="text" id="u"><button>Continue</button></form>`,
    );
    expect(detect()[0]?.username).toBe(input("#u"));
  });

  test("webauthn autocomplete marks an identifier step", () => {
    render(
      `<form><input type="text" id="u" autocomplete="webauthn"><button>Continue</button></form>`,
    );
    expect(detect()[0]?.username).toBe(input("#u"));
  });

  test("a placeholder-only email box without login context is not a step", () => {
    render(
      `<footer><input type="text" placeholder="Your email address"><button>Subscribe</button></footer>`,
    );
    expect(detect()).toEqual([]);
  });

  test("a newsletter email box is not a step (xda-developers.com)", () => {
    render(
      `<div><input type="email" name="email" placeholder="Email Address"><button>Subscribe</button></div>`,
    );
    expect(detect()).toEqual([]);
  });

  test("a code field between username and password is never the username", () => {
    render(
      `<form><input type="text" id="u"><input type="password" id="p"><input type="text" id="c" placeholder="Enter code"></form>
       <form><input type="text" id="u2" name="login"><input type="text" id="otp" autocomplete="one-time-code"><input type="password"></form>`,
    );
    const [first, second] = detect();
    expect(first?.username).toBe(input("#u"));
    expect(second?.username).toBe(input("#u2"));
  });

  test("a search box is not an identifier step", () => {
    render(
      `<form><input type="text" name="user_search" placeholder="Search users"><button>Go</button></form>`,
    );
    expect(detect()).toEqual([]);
  });

  test("hidden password field is ignored", () => {
    render(`<form><input type="text"><input type="password" style="display: none"></form>`);
    expect(detect()).toEqual([]);
  });

  test("field in an open shadow root", () => {
    render(`<div id="host"></div>`);
    const shadow = document.getElementById("host")!.attachShadow({ mode: "open" });
    shadow.innerHTML = `<form><input type="text" id="u"><input type="password" id="p"></form>`;
    const [form] = detect();
    expect(form?.username).toBe(input("#u", shadow));
    expect(form?.password).toBe(input("#p", shadow));
  });
});

describe("isVisible", () => {
  const stub = (
    el: Element,
    width: number,
    height: number,
    shown = true,
    coords: { left?: number; top?: number } = {},
  ) => {
    const left = coords.left ?? 10;
    const top = coords.top ?? 10;
    el.getClientRects = () => (shown ? [{}] : []) as unknown as DOMRectList;
    el.getBoundingClientRect = () =>
      ({
        width,
        height,
        left,
        top,
        right: left + width,
        bottom: top + height,
      }) as DOMRect;
  };

  test("requires layout, size, visibility and opacity", () => {
    render(
      `<input id="a"><input id="b" style="visibility: hidden"><input id="c" style="opacity: 0.05"><input id="d" disabled>`,
    );
    const [a, b, c, d] = ["a", "b", "c", "d"].map((id) => input(`#${id}`));
    for (const el of [a!, b!, c!, d!]) {
      stub(el, 100, 20);
    }
    expect(isVisible(a!)).toBe(true);
    expect(isVisible(b!)).toBe(false);
    expect(isVisible(c!)).toBe(false);
    expect(isVisible(d!)).toBe(false);
    stub(a!, 4, 20);
    expect(isVisible(a!)).toBe(false);
    stub(a!, 100, 20, false);
    expect(isVisible(a!)).toBe(false);
  });

  test("rejects ancestor zero opacity, clipped containers, off-screen coords, and clip hiding", () => {
    render(`
      <div style="opacity: 0"><input id="anc-op" type="password"></div>
      <div style="opacity: 0.2"><div style="opacity: 0.2"><input id="nested-op" type="password"></div></div>
      <div id="clip-wrap" style="overflow: hidden"><input id="clipped" type="password"></div>
      <input id="offscreen" type="password">
      <input id="sr-only" type="password" style="clip: rect(0px, 0px, 0px, 0px)">
      <input id="clip-path" type="password" style="clip-path: inset(100%)">
    `);
    for (const id of ["anc-op", "nested-op", "clipped", "sr-only", "clip-path"]) {
      stub(input(`#${id}`), 120, 24);
    }
    stub(document.getElementById("clip-wrap")!, 0, 0, true, { left: 0, top: 0 });
    stub(input("#offscreen"), 120, 24, true, { left: -9999, top: 10 });

    expect(isVisible(input("#anc-op"))).toBe(false);
    expect(isVisible(input("#nested-op"))).toBe(false);
    expect(isVisible(input("#clipped"))).toBe(false);
    expect(isVisible(input("#offscreen"))).toBe(false);
    expect(isVisible(input("#sr-only"))).toBe(false);
    expect(isVisible(input("#clip-path"))).toBe(false);
  });
});

test("findLoginForms with the default visibility check sees nothing without layout", () => {
  render(`<form><input type="text"><input type="password"></form>`);
  expect(findLoginForms(document)).toEqual([]);
});
