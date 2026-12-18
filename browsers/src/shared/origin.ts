export function webOrigin(url: string | undefined): string | null {
  if (!url) {
    return null;
  }
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return null;
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return null;
  }
  return parsed.origin;
}

export function webPath(url: string): string {
  return new URL(url).pathname;
}

export interface FrameWindow {
  readonly top: unknown;
  readonly parent: unknown;
  readonly location: { readonly origin: string };
}

const MAX_FRAME_DEPTH = 64;

/**
 * True only when `win` has a non-opaque web origin and every ancestor frame up to `win.top`
 * shares that exact origin. Rejects `A -> B -> A` nested cross-origin iframes and sandboxed
 * `"null"` origins without needing the `webNavigation` permission.
 */
export function sameOriginWithAncestors(win: FrameWindow): boolean {
  const origin = win.location.origin;
  if (!origin || origin === "null" || win.top === null || win.top === undefined) {
    return false;
  }
  try {
    let current: FrameWindow = win;
    let depth = 0;
    while (current !== current.top) {
      if (++depth > MAX_FRAME_DEPTH) {
        return false;
      }
      const parent = current.parent as FrameWindow | null | undefined;
      if (!parent || parent === current || parent.location.origin !== origin) {
        return false;
      }
      current = parent;
    }
    return true;
  } catch {
    return false;
  }
}
