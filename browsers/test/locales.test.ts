import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vite-plus/test";
import {
  EN_FTL_PATH,
  EN_TS_PATH,
  compileLocale,
  compileLocaleToMessages,
  generateEnTs,
} from "../scripts/gen-locales.mjs";
import { EN_MESSAGES } from "../src/shared/i18n-en.ts";
import { t } from "../src/shared/i18n.ts";

function collectSourceText(dir: string): string {
  let combined = "";
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) {
      combined += collectSourceText(full);
    } else if (full.endsWith(".ts") && !full.endsWith("i18n-en.ts")) {
      combined += readFileSync(full, "utf8");
    }
  }
  return combined;
}

describe("extension locales", () => {
  it("committed i18n-en.ts matches the generator output", () => {
    const generated = generateEnTs(readFileSync(EN_FTL_PATH, "utf8"));
    expect(readFileSync(EN_TS_PATH, "utf8")).toBe(generated);
  });

  it("compiles terms and placeholders into WebExtension messages.json format", () => {
    const messages = compileLocaleToMessages(
      [
        "-app-name = Vaultkeeper",
        "## Comment",
        "# Translator note",
        "greeting-error = { -app-name } failed ({ $reason }) on { $host }.",
      ].join("\n"),
    );
    expect(messages).toEqual({
      greeting_error: {
        message: "Vaultkeeper failed ($REASON$) on $HOST$.",
        description: "Translator note",
        placeholders: {
          reason: { content: "$1" },
          host: { content: "$2" },
        },
      },
    });
  });

  it("rejects key collisions after hyphen-to-underscore normalization", () => {
    expect(() => compileLocaleToMessages("foo-bar = One\nfoo_bar = Two\n")).toThrow(/collision/);
  });

  it("rejects unsupported Fluent select expressions", () => {
    expect(() =>
      compileLocaleToMessages(
        "items = { $count ->\n    [one] One item\n   *[other] { $count } items\n}\n",
      ),
    ).toThrow(/unsupported Fluent expression/);
  });

  it("references every key in src/ or a manifest", () => {
    const root = resolve(EN_TS_PATH, "../../..");
    const srcText = collectSourceText(resolve(root, "src"));
    const manifestText = ["base", "chrome", "firefox", "safari"]
      .map((name) => readFileSync(resolve(root, `manifest.${name}.json`), "utf8"))
      .join("\n");
    for (const key of Object.keys(EN_MESSAGES)) {
      const used = srcText.includes(`"${key}"`) || manifestText.includes(`__MSG_${key}__`);
      expect(used, `unused locale key: ${key}`).toBe(true);
    }
  });

  it("aligns reordered placeholders to canonical English indices and rejects unknown vars", () => {
    const { placeholderOrders } = compileLocale(
      "greeting-error = Failed ({ $reason }) on { $host }.\n",
    );
    const translated = compileLocaleToMessages(
      "greeting-error = En { $host } falló ({ $reason }).\n",
      placeholderOrders,
    );
    expect(translated).toEqual({
      greeting_error: {
        message: "En $HOST$ falló ($REASON$).",
        placeholders: {
          host: { content: "$2" },
          reason: { content: "$1" },
        },
      },
    });
    expect(() =>
      compileLocaleToMessages("greeting-error = Failed on { $other }.\n", placeholderOrders),
    ).toThrow(/not present in English source/);
  });

  it("escapes literal dollar signs in WebExtension messages while keeping raw text", () => {
    const { webExtMessages, rawMessages } = compileLocale("price = Costs $5 total\n");
    expect(webExtMessages.price?.message).toBe("Costs $$5 total");
    expect(rawMessages.price).toBe("Costs $5 total");
  });

  it("falls back to formatted English strings when browser.i18n is absent", () => {
    expect(t("popup_locked")).toBe("Vaultkeeper is locked.");
    expect(t("popup_error", { reason: "timeout" })).toBe(
      "Vaultkeeper returned an error (timeout).",
    );
  });
});
