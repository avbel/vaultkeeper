export interface WebExtMessageEntry {
  message: string;
  description?: string;
  placeholders?: Record<string, { content: string }>;
}

export declare const LOCALES_DIR: string;
export declare const EN_FTL_PATH: string;
export declare const EN_TS_PATH: string;
export declare function compileLocale(
  ftlSource: string,
  canonicalPlaceholderOrders?: Record<string, readonly string[]>,
): {
  webExtMessages: Record<string, WebExtMessageEntry>;
  rawMessages: Record<string, string>;
  placeholderOrders: Record<string, string[]>;
};
export declare function compileLocaleToMessages(
  ftlSource: string,
  canonicalPlaceholderOrders?: Record<string, readonly string[]>,
): Record<string, WebExtMessageEntry>;
export declare function listLocales(): string[];
export declare function generateEnTs(ftlSource: string): string;
