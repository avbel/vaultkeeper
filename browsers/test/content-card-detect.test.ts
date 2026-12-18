// @vitest-environment jsdom
import { beforeEach, describe, expect, test } from "vite-plus/test";
import { findCardForms, isVisibleCardControl } from "../src/content/card-detect.ts";
import { findLoginForms } from "../src/content/detect.ts";
import { input, render } from "./content-dom.ts";

const alwaysVisible = () => true;

beforeEach(() => {
  document.body.innerHTML = "";
});

describe("findCardForms", () => {
  test("detects a standard autocomplete cc-* checkout form", () => {
    render(`
      <form id="pay">
        <input id="name" autocomplete="cc-name">
        <input id="num" autocomplete="cc-number">
        <input id="exp" autocomplete="cc-exp">
        <input id="cvc" autocomplete="cc-csc">
      </form>
    `);
    const [form, ...rest] = findCardForms(document, { isVisible: alwaysVisible });
    expect(rest).toHaveLength(0);
    expect(form?.cardholderName).toBe(input("#name"));
    expect(form?.number).toBe(input("#num"));
    expect(form?.exp).toBe(input("#exp"));
    expect(form?.code).toBe(input("#cvc"));
    expect(form?.container).toBe(document.getElementById("pay"));
  });

  test("detects split expiry select elements", () => {
    render(`
      <form id="pay">
        <input id="num" name="card_number">
        <select id="m" autocomplete="cc-exp-month"><option value="04">04</option></select>
        <select id="y" autocomplete="cc-exp-year"><option value="2030">2030</option></select>
        <input id="cvv" name="cvv" type="password">
      </form>
    `);
    const [form] = findCardForms(document, { isVisible: alwaysVisible });
    expect(form?.number).toBe(input("#num"));
    expect(form?.expMonth).toBe(document.getElementById("m"));
    expect(form?.expYear).toBe(document.getElementById("y"));
    expect(form?.code).toBe(input("#cvv"));
  });

  test("detects heuristic card fields without autocomplete", () => {
    render(`
      <form id="checkout">
        <label for="a">Name on card</label><input id="a" type="text">
        <label for="b">Card number</label><input id="b" type="tel">
        <label for="c">Expiration date</label><input id="c" placeholder="MM/YY">
        <label for="d">Security code</label><input id="d" type="text">
      </form>
    `);
    const [form] = findCardForms(document, { isVisible: alwaysVisible });
    expect(form?.cardholderName).toBe(input("#a"));
    expect(form?.number).toBe(input("#b"));
    expect(form?.exp).toBe(input("#c"));
    expect(form?.code).toBe(input("#d"));
  });

  test("detects single-field hosted iframe with explicit cc-number", () => {
    render(`<input id="n" autocomplete="cc-number">`);
    const [form] = findCardForms(document, { isVisible: alwaysVisible });
    expect(form?.number).toBe(input("#n"));
  });

  test("ignores gift cards, promo codes, and login forms", () => {
    render(`
      <form>
        <input name="gift_card_number" placeholder="Gift card number">
        <input name="promo_code" placeholder="Promo code">
        <input name="email" type="email" autocomplete="username">
        <input name="password" type="password" autocomplete="current-password">
      </form>
    `);
    expect(findCardForms(document, { isVisible: alwaysVisible })).toEqual([]);
  });

  test("detects card fields inside open shadow roots", () => {
    const host = document.createElement("div");
    const shadow = host.attachShadow({ mode: "open" });
    shadow.innerHTML = `<form><input id="num" autocomplete="cc-number"><input id="cvc" autocomplete="cc-csc"></form>`;
    document.body.append(host);
    const [form] = findCardForms(document, { isVisible: alwaysVisible });
    expect(form?.number).toBe(shadow.getElementById("num"));
    expect(form?.code).toBe(shadow.getElementById("cvc"));
  });

  test("detects snake_case checkout field names and ignores words ending in pan", () => {
    render(`
      <form id="shipping">
        <input id="country" name="country" placeholder="e.g. Japan">
        <input id="span" name="company_span">
      </form>
      <form id="pay">
        <input id="num" name="cc_number">
        <select id="m" name="cc_exp_month"><option value="04">04</option></select>
        <select id="y" name="card_exp_year"><option value="2031">2031</option></select>
        <input id="cvv" name="cc_cvv" type="password">
      </form>
    `);
    const forms = findCardForms(document, { isVisible: alwaysVisible });
    expect(forms).toHaveLength(1);
    expect(forms[0]?.container).toBe(document.getElementById("pay"));
    expect(forms[0]?.number).toBe(input("#num"));
    expect(forms[0]?.expMonth).toBe(document.getElementById("m"));
    expect(forms[0]?.expYear).toBe(document.getElementById("y"));
    expect(forms[0]?.code).toBe(input("#cvv"));
  });

  test("masked CVV password inputs are not detected as login forms", () => {
    render(`
      <form id="pay">
        <input id="email" type="email" name="receipt_email">
        <input id="num" autocomplete="cc-number">
        <input id="cvc" type="password" autocomplete="cc-csc">
        <input id="cvv" type="password" name="card_cvv">
      </form>
    `);
    expect(findLoginForms(document, { isVisible: alwaysVisible })).toEqual([]);
  });

  test("isVisibleCardControl rejects card fields hidden by ancestor opacity or off-screen coords", () => {
    render(`
      <form>
        <div style="opacity: 0"><input id="hidden-pan" autocomplete="cc-number"></div>
        <input id="offscreen-cvc" autocomplete="cc-csc">
      </form>
    `);
    const pan = input("#hidden-pan");
    const cvc = input("#offscreen-cvc");
    pan.getClientRects = () => [{}] as unknown as DOMRectList;
    pan.getBoundingClientRect = () =>
      ({ width: 120, height: 24, left: 10, top: 10, right: 130, bottom: 34 }) as DOMRect;
    cvc.getClientRects = () => [{}] as unknown as DOMRectList;
    cvc.getBoundingClientRect = () =>
      ({ width: 80, height: 24, left: -9999, top: 10, right: -9919, bottom: 34 }) as DOMRect;
    expect(isVisibleCardControl(pan)).toBe(false);
    expect(isVisibleCardControl(cvc)).toBe(false);
  });
});
