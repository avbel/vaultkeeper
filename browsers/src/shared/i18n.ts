import { api } from "./api.ts";
import { EN_MESSAGES, EN_PLACEHOLDERS, type MessageKey } from "./i18n-en.ts";

export type { MessageKey };

function formatFallback(key: MessageKey, vars?: Record<string, string>): string {
  const template: string = EN_MESSAGES[key];
  if (!vars) {
    return template;
  }
  return template.replace(/\{\s*\$([a-zA-Z0-9_-]+)\s*\}/g, (match, name: string) =>
    Object.hasOwn(vars, name) ? (vars[name] ?? match) : match,
  );
}

/**
 * Translates an extension message key using `browser.i18n.getMessage` when available, falling back
 * to the embedded English template (for Vitest/jsdom and missing-key safety).
 */
export function t(key: MessageKey, vars?: Record<string, string>): string {
  const names = EN_PLACEHOLDERS[key];
  const substitutions = names ? names.map((name) => vars?.[name] ?? "") : undefined;
  const localized = api?.i18n?.getMessage?.(key, substitutions);
  if (localized) {
    return localized;
  }
  return formatFallback(key, vars);
}
