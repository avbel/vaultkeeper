const SAFARI_SCHEME = "safari-web-extension:";

export function isSafari(runtime: { getURL(path: string): string }): boolean {
  return runtime.getURL("/").startsWith(SAFARI_SCHEME);
}

/**
 * Where a reply goes: the very document that asked, so a page that has navigated since gets
 * nothing. Safari refuses a target naming both ids; the document id alone is the stricter one.
 */
export function messageTarget(
  safari: boolean,
  frameId: number,
  documentId?: string,
): { frameId?: number; documentId?: string } {
  if (!documentId) {
    return { frameId };
  }
  return safari ? { documentId } : { frameId, documentId };
}
