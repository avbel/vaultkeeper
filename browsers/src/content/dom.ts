export function composedParent(node: Node): Element | null {
  if (node.parentElement) {
    return node.parentElement;
  }
  const root = node.getRootNode();
  if (root instanceof ShadowRoot) {
    return root.host;
  }
  return null;
}

export function composedContains(container: Element, node: Node): boolean {
  let current: Node | null = node;
  while (current) {
    if (current === container) {
      return true;
    }
    current = composedParent(current);
  }
  return false;
}

export function composedClosest(node: Element, localName: string): Element | null {
  let current: Element | null = node;
  while (current) {
    if (current.localName === localName) {
      return current;
    }
    current = composedParent(current);
  }
  return null;
}

export function eventTarget(event: Event): Element | null {
  const first = event.composedPath()[0];
  return first instanceof Element ? first : null;
}

export function isInput(node: unknown): node is HTMLInputElement {
  return node instanceof Element && node.localName === "input";
}

const MIN_VISIBLE_SIZE_PX = 8;
const MIN_VISIBLE_OPACITY = 0.1;
const ZERO_CLIP_RECT = /^rect\(\s*0(?:px)?\s*,?\s*0(?:px)?\s*,?\s*0(?:px)?\s*,?\s*0(?:px)?\s*\)$/i;
const HIDDEN_CLIP_PATH = /^inset\(\s*(?:50|100)%|^circle\(\s*0(?:px|%|(?:\s|$))/i;
const CLIPPING_OVERFLOW = new Set(["hidden", "clip"]);

/**
 * Verifies an input/select is genuinely visible to the user, walking ancestor styles to catch
 * non-inherited `opacity: 0`, zero-size `overflow: hidden`/`clip` wrappers, clip-path/clip hiding,
 * and negative off-screen coordinates.
 */
export function isVisibleControl(el: Element): boolean {
  if (!el.isConnected) {
    return false;
  }
  if (el.getClientRects().length === 0) {
    return false;
  }
  const rect = el.getBoundingClientRect();
  if (rect.width < MIN_VISIBLE_SIZE_PX || rect.height < MIN_VISIBLE_SIZE_PX) {
    return false;
  }
  const win = el.ownerDocument.defaultView;
  if (!win) {
    return false;
  }
  if (
    typeof rect.right === "number" &&
    typeof rect.bottom === "number" &&
    typeof rect.left === "number" &&
    typeof rect.top === "number"
  ) {
    const scrollX = typeof win.scrollX === "number" ? win.scrollX : 0;
    const scrollY = typeof win.scrollY === "number" ? win.scrollY : 0;
    if (rect.right + scrollX <= 0 || rect.bottom + scrollY <= 0) {
      return false;
    }
  }
  if (
    typeof el.checkVisibility === "function" &&
    !el.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })
  ) {
    return false;
  }

  let visibleLeft = rect.left;
  let visibleTop = rect.top;
  let visibleRight = rect.right;
  let visibleBottom = rect.bottom;
  const hasBoxCoords =
    Number.isFinite(visibleLeft) &&
    Number.isFinite(visibleTop) &&
    Number.isFinite(visibleRight) &&
    Number.isFinite(visibleBottom);

  let cumulativeOpacity = 1;
  for (let node: Element | null = el; node; node = composedParent(node)) {
    const style = win.getComputedStyle(node);
    if (
      style.display === "none" ||
      style.visibility === "hidden" ||
      style.visibility === "collapse"
    ) {
      return false;
    }
    const opacity = Number.parseFloat(style.opacity);
    if (!Number.isNaN(opacity)) {
      cumulativeOpacity *= opacity;
      if (cumulativeOpacity < MIN_VISIBLE_OPACITY) {
        return false;
      }
    }
    if (ZERO_CLIP_RECT.test(style.clip) || HIDDEN_CLIP_PATH.test(style.clipPath)) {
      return false;
    }
    if (
      node !== el &&
      hasBoxCoords &&
      (CLIPPING_OVERFLOW.has(style.overflowX) || CLIPPING_OVERFLOW.has(style.overflowY))
    ) {
      const box = node.getBoundingClientRect();
      if (
        Number.isFinite(box.left) &&
        Number.isFinite(box.top) &&
        Number.isFinite(box.right) &&
        Number.isFinite(box.bottom)
      ) {
        if (CLIPPING_OVERFLOW.has(style.overflowX)) {
          visibleLeft = Math.max(visibleLeft, box.left);
          visibleRight = Math.min(visibleRight, box.right);
        }
        if (CLIPPING_OVERFLOW.has(style.overflowY)) {
          visibleTop = Math.max(visibleTop, box.top);
          visibleBottom = Math.min(visibleBottom, box.bottom);
        }
        if (
          visibleRight - visibleLeft < MIN_VISIBLE_SIZE_PX ||
          visibleBottom - visibleTop < MIN_VISIBLE_SIZE_PX
        ) {
          return false;
        }
      }
    }
  }
  return true;
}
