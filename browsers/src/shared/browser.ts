const SAFARI_SCHEME = "safari-web-extension:";

export function isSafari(runtime: { getURL(path: string): string }): boolean {
  return runtime.getURL("/").startsWith(SAFARI_SCHEME);
}
