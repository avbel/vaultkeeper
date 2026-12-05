// @vitest-environment jsdom
import { beforeEach, describe, expect, test, vi } from "vite-plus/test";
import { beginCardFill, beginFill } from "../src/content/begin.ts";
import { findCardForms } from "../src/content/card-detect.ts";
import { createCardFiller } from "../src/content/card-fill.ts";
import { findLoginForms } from "../src/content/detect.ts";
import { NONCE_TTL_MS } from "../src/content/fill.ts";
import type { ToBackground } from "../src/shared/messages.ts";
import { input, render } from "./content-dom.ts";

const alwaysVisible = () => true;

beforeEach(() => {
  document.body.innerHTML = "";
});

describe("createCardFiller", () => {
  test("requests only present fields and fills combined MM/YY expiry", () => {
    render(`
      <form>
        <input id="name" autocomplete="cc-name">
        <input id="num" autocomplete="cc-number">
        <input id="exp" autocomplete="cc-exp" placeholder="MM/YY">
        <input id="cvc" autocomplete="cc-csc">
      </form>
    `);
    const [form] = findCardForms(document, { isVisible: alwaysVisible });
    const sent: ToBackground[] = [];
    const filler = createCardFiller({
      send: (m) => sent.push(m),
      isVisible: alwaysVisible,
      origin: () => "https://shop.example",
      path: () => "/checkout",
    });

    expect(filler.request(form!)).toBe(true);
    expect(filler.isPending()).toBe(true);
    // Second request while pending is ignored.
    expect(filler.request(form!)).toBe(false);

    const req = sent[0] as Extract<ToBackground, { kind: "card_fill_request" }>;
    expect(req.kind).toBe("card_fill_request");
    expect(req.fields).toEqual({
      cardholder_name: true,
      number: true,
      exp_month: true,
      exp_year: true,
      code: true,
    });

    const events: string[] = [];
    input("#num").addEventListener("input", () => events.push("input"));
    input("#num").addEventListener("change", () => events.push("change"));

    const outcome = filler.applyResult({
      kind: "card_fill_result",
      nonce: req.nonce,
      cardholder_name: "Ada Lovelace",
      number: "4111 1111 1111 4242",
      exp_month: "4",
      exp_year: "2031",
      code: "123",
      theme: "dark",
    });

    expect(outcome).toEqual({ claimed: true, filled: 4 });
    expect(input("#name").value).toBe("Ada Lovelace");
    expect(input("#num").value).toBe("4111111111114242");
    expect(input("#exp").value).toBe("04/31");
    expect(input("#cvc").value).toBe("123");
    expect(events).toEqual(["input", "change"]);
    expect(filler.isPending()).toBe(false);
  });

  test("formats MM/YYYY and fills select month/year options", () => {
    render(`
      <form>
        <input id="num" autocomplete="cc-number">
        <input id="exp" autocomplete="cc-exp" placeholder="MM/YYYY">
        <select id="m" autocomplete="cc-exp-month">
          <option value="">Month</option>
          <option value="04">04 - April</option>
        </select>
        <select id="y" autocomplete="cc-exp-year">
          <option value="">Year</option>
          <option value="31">2031</option>
        </select>
      </form>
    `);
    const [form] = findCardForms(document, { isVisible: alwaysVisible });
    const sent: ToBackground[] = [];
    const filler = createCardFiller({
      send: (m) => sent.push(m),
      isVisible: alwaysVisible,
      origin: () => "https://shop.example",
      path: () => "/pay",
    });

    expect(filler.request(form!)).toBe(true);
    const req = sent[0] as Extract<ToBackground, { kind: "card_fill_request" }>;
    const outcome = filler.applyResult({
      kind: "card_fill_result",
      nonce: req.nonce,
      cardholder_name: null,
      number: "4111111111114242",
      exp_month: "04",
      exp_year: "2031",
      code: null,
      theme: "light",
    });
    expect(outcome).toEqual({ claimed: true, filled: 4 });
    expect(input("#exp").value).toBe("04/2031");
    expect((document.getElementById("m") as HTMLSelectElement).value).toBe("04");
    expect((document.getElementById("y") as HTMLSelectElement).value).toBe("31");
  });

  test("rejects expired nonce or changed origin", () => {
    render(`<form><input id="num" autocomplete="cc-number"></form>`);
    const [form] = findCardForms(document, { isVisible: alwaysVisible });
    let time = 1_000;
    let currentOrigin = "https://shop.example";
    const sent: ToBackground[] = [];
    const filler = createCardFiller({
      send: (m) => sent.push(m),
      isVisible: alwaysVisible,
      now: () => time,
      origin: () => currentOrigin,
      path: () => "/pay",
    });

    filler.request(form!);
    const req1 = sent[0] as Extract<ToBackground, { kind: "card_fill_request" }>;
    time += NONCE_TTL_MS + 1;
    expect(
      filler.applyResult({
        kind: "card_fill_result",
        nonce: req1.nonce,
        cardholder_name: null,
        number: "4111111111114242",
        exp_month: null,
        exp_year: null,
        code: null,
        theme: "system",
      }),
    ).toEqual({ claimed: false, filled: 0 });
    expect(input("#num").value).toBe("");

    filler.request(form!);
    const req2 = sent[1] as Extract<ToBackground, { kind: "card_fill_request" }>;
    currentOrigin = "https://other.example";
    expect(
      filler.applyResult({
        kind: "card_fill_result",
        nonce: req2.nonce,
        cardholder_name: null,
        number: "4111111111114242",
        exp_month: null,
        exp_year: null,
        code: null,
        theme: "system",
      }),
    ).toEqual({ claimed: false, filled: 0 });
  });

  test("beginCardFill and beginFill fall back to card form when no login form exists", () => {
    render(`<form><input id="num" autocomplete="cc-number"></form>`);
    const cards = findCardForms(document, { isVisible: alwaysVisible });
    const cardRequest = vi.fn(() => true);
    const loginRequest = vi.fn(() => true);
    const toast = vi.fn();

    expect(
      beginCardFill({
        rescanCards: () => cards,
        active: () => null,
        cardFiller: { request: cardRequest, isPending: () => false },
        toast,
      }),
    ).toBe(true);
    expect(cardRequest).toHaveBeenCalledWith(cards[0]);

    cardRequest.mockClear();
    expect(
      beginFill(
        {
          rescan: () => [],
          rescanCards: () => cards,
          active: () => null,
          filler: { request: loginRequest, isPending: () => false },
          cardFiller: { request: cardRequest, isPending: () => false },
          toast,
        },
        false,
      ),
    ).toBe(true);
    expect(cardRequest).toHaveBeenCalledWith(cards[0]);
    expect(loginRequest).not.toHaveBeenCalled();
  });

  test("respects two-digit MM / YY placeholder even when maxlength is 7", () => {
    render(
      `<form><input id="exp" autocomplete="cc-exp" placeholder="MM / YY" maxlength="7"></form>`,
    );
    const [form] = findCardForms(document, { isVisible: alwaysVisible });
    const sent: ToBackground[] = [];
    const filler = createCardFiller({
      send: (m) => sent.push(m),
      isVisible: alwaysVisible,
      origin: () => "https://shop.example",
      path: () => "/pay",
    });

    expect(filler.request(form!)).toBe(true);
    const req = sent[0] as Extract<ToBackground, { kind: "card_fill_request" }>;
    filler.applyResult({
      kind: "card_fill_result",
      nonce: req.nonce,
      cardholder_name: null,
      number: null,
      exp_month: "4",
      exp_year: "2031",
      code: null,
      theme: "dark",
    });
    expect(input("#exp").value).toBe("04/31");
  });

  test("beginFill prefers card fill when a card field is focused inside a shared form", () => {
    render(`
      <form id="shared">
        <input id="email" type="email" autocomplete="username">
        <input id="pw" type="password" autocomplete="current-password">
        <input id="num" autocomplete="cc-number">
      </form>
    `);
    const logins = findLoginForms(document, { isVisible: alwaysVisible });
    const cards = findCardForms(document, { isVisible: alwaysVisible });
    const cardRequest = vi.fn(() => true);
    const loginRequest = vi.fn(() => true);

    expect(
      beginFill(
        {
          rescan: () => logins,
          rescanCards: () => cards,
          active: () => input("#num"),
          filler: { request: loginRequest, isPending: () => false },
          cardFiller: { request: cardRequest, isPending: () => false },
          toast: vi.fn(),
        },
        false,
      ),
    ).toBe(true);
    expect(cardRequest).toHaveBeenCalledWith(cards[0]);
    expect(loginRequest).not.toHaveBeenCalled();
  });
});
