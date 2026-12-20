import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { FluentParser } from "@fluent/syntax";

const here = dirname(fileURLToPath(import.meta.url));
export const LOCALES_DIR = resolve(here, "../locales");
export const EN_FTL_PATH = resolve(LOCALES_DIR, "en/extension.ftl");
export const EN_TS_PATH = resolve(here, "../src/shared/i18n-en.ts");

const parser = new FluentParser({ withSpans: false });

function toWebExtKey(ftlId) {
  return ftlId.replaceAll("-", "_");
}

function renderPattern(pattern, terms, messageId, state, canonicalOrder) {
  let chromeMessage = "";
  let rawMessage = "";
  for (const element of pattern.elements) {
    if (element.type === "TextElement") {
      // WebExtension messages.json treats `$` as a substitution marker; escape literals as `$$`.
      chromeMessage += element.value.replaceAll("$", () => "$$");
      rawMessage += element.value;
      continue;
    }
    if (element.type === "Placeable") {
      const expr = element.expression;
      if (expr.type === "TermReference") {
        const term = terms.get(expr.id.name);
        if (!term) {
          throw new Error(`message "${messageId}" references unknown term "-${expr.id.name}"`);
        }
        const rendered = renderPattern(term, terms, messageId, state, canonicalOrder);
        chromeMessage += rendered.chromeMessage;
        rawMessage += rendered.rawMessage;
        continue;
      }
      if (expr.type === "VariableReference") {
        const name = expr.id.name;
        const placeholderKey = name.toLowerCase();
        if (!state.order.includes(name)) {
          if (canonicalOrder) {
            const canonicalIndex = canonicalOrder.indexOf(name);
            if (canonicalIndex === -1) {
              throw new Error(
                `message "${messageId}" references variable "$${name}" not present in English source`,
              );
            }
            state.order.push(name);
            state.placeholders[placeholderKey] = { content: `$${canonicalIndex + 1}` };
          } else {
            state.order.push(name);
            state.placeholders[placeholderKey] = { content: `$${state.order.length}` };
          }
        }
        chromeMessage += `$${name.toUpperCase()}$`;
        rawMessage += `{ $${name} }`;
        continue;
      }
      throw new Error(
        `message "${messageId}" uses unsupported Fluent expression "${expr.type}"; ` +
          `extension.ftl only allows text, term references, and variable references for WebExtension messages.json`,
      );
    }
    throw new Error(`message "${messageId}" uses unsupported pattern element "${element.type}"`);
  }
  return { chromeMessage, rawMessage };
}

/**
 * Compiles a Fluent (.ftl) file into WebExtension messages.json entries plus raw English
 * fallback templates and deterministic placeholder ordering.
 * When `canonicalPlaceholderOrders` is supplied (for non-English locales), placeholder indices
 * (`$1`, `$2`, ...) follow the English order so translated strings can reorder variables safely.
 */
export function compileLocale(ftlSource, canonicalPlaceholderOrders) {
  const resource = parser.parse(ftlSource);
  const terms = new Map();
  const messages = [];

  for (const entry of resource.body) {
    if (entry.type === "Junk") {
      throw new Error(`Fluent parse error: ${entry.annotations.map((a) => a.message).join("; ")}`);
    }
    if (entry.type === "Term") {
      if (!entry.value) {
        throw new Error(`term "-${entry.id.name}" has no value`);
      }
      terms.set(entry.id.name, entry.value);
    } else if (entry.type === "Message") {
      messages.push(entry);
    }
  }

  const webExtMessages = {};
  const rawMessages = {};
  const placeholderOrders = {};
  const seenKeys = new Map();

  for (const msg of messages) {
    const ftlId = msg.id.name;
    if (!msg.value) {
      throw new Error(`message "${ftlId}" has no value`);
    }
    const key = toWebExtKey(ftlId);
    const previous = seenKeys.get(key);
    if (previous) {
      throw new Error(
        `WebExtension key collision: "${previous}" and "${ftlId}" both map to "${key}"`,
      );
    }
    seenKeys.set(key, ftlId);

    const state = { order: [], placeholders: {} };
    const canonicalOrder = canonicalPlaceholderOrders?.[key];
    const { chromeMessage, rawMessage } = renderPattern(
      msg.value,
      terms,
      ftlId,
      state,
      canonicalOrder,
    );

    const entry = { message: chromeMessage };
    if (msg.comment?.content) {
      entry.description = msg.comment.content.trim();
    }
    if (state.order.length > 0) {
      entry.placeholders = state.placeholders;
    }
    webExtMessages[key] = entry;
    rawMessages[key] = rawMessage;
    if (state.order.length > 0) {
      placeholderOrders[key] = state.order;
    }
  }

  return { webExtMessages, rawMessages, placeholderOrders };
}

export function compileLocaleToMessages(ftlSource, canonicalPlaceholderOrders) {
  return compileLocale(ftlSource, canonicalPlaceholderOrders).webExtMessages;
}

export function listLocales() {
  if (!existsSync(LOCALES_DIR)) {
    return [];
  }
  return readdirSync(LOCALES_DIR, { withFileTypes: true })
    .filter((entry) => entry.isDirectory())
    .map((entry) => entry.name)
    .filter((lang) => existsSync(resolve(LOCALES_DIR, lang, "extension.ftl")))
    .sort();
}

export function generateEnTs(ftlSource) {
  const { rawMessages, placeholderOrders } = compileLocale(ftlSource);
  const messageLines = Object.entries(rawMessages).map(([key, value]) => {
    const inline = `  ${key}: ${JSON.stringify(value)},`;
    return inline.length > 100 ? `  ${key}:\n    ${JSON.stringify(value)},` : inline;
  });
  const placeholderLines = Object.entries(placeholderOrders).map(
    ([key, names]) => `  ${key}: ${JSON.stringify(names)},`,
  );

  return [
    "// Generated by scripts/gen-locales.mjs from locales/en/extension.ftl. Do not edit by hand.",
    "export const EN_MESSAGES = {",
    ...messageLines,
    "} as const;",
    "",
    "export type MessageKey = keyof typeof EN_MESSAGES;",
    "",
    "export const EN_PLACEHOLDERS: Partial<Record<MessageKey, readonly string[]>> = {",
    ...placeholderLines,
    "};",
    "",
  ].join("\n");
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const output = generateEnTs(readFileSync(EN_FTL_PATH, "utf8"));
  writeFileSync(EN_TS_PATH, output);
  console.log(`wrote ${EN_TS_PATH}`);
}
