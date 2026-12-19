const INSERT_TYPES = new Set([
  "insertText",
  "insertFromPaste",
  "insertFromPasteAsQuotation",
  "insertFromDrop",
  "insertFromYank",
]);

export interface TextRange {
  start: number;
  end: number;
}

// Rebuilds what the user typed from trusted input events alone, never from `el.value`, which a page
// can rewrite from a `beforeinput` handler. `selection` is the caret or range the field had just
// before the edit; without it the edit is taken to happen at the end. Returns null once an edit
// cannot be modelled (IME, an unknown input type); the model recovers when the field becomes empty.
export function applyInput(
  previous: string | null | undefined,
  event: Event,
  value: string,
  selection?: TextRange,
): string | null {
  if (value === "") {
    return "";
  }
  if (previous === null) {
    return null;
  }
  const base = previous ?? "";
  const start = Math.min(selection?.start ?? base.length, base.length);
  const end = Math.min(selection?.end ?? base.length, base.length);
  const { inputType, data, dataTransfer } = event as InputEvent;
  if (typeof inputType !== "string") {
    return null;
  }
  if (INSERT_TYPES.has(inputType)) {
    const inserted = data ?? dataTransfer?.getData("text/plain") ?? null;
    return inserted === null ? null : base.slice(0, start) + inserted + base.slice(end);
  }
  if (start !== end) {
    return inputType.startsWith("delete") ? base.slice(0, start) + base.slice(end) : null;
  }
  if (inputType === "deleteContentBackward") {
    return base.slice(0, lastCodePointStart(base, start)) + base.slice(start);
  }
  if (inputType === "deleteContentForward") {
    return base.slice(0, start) + base.slice(nextCodePointEnd(base, start));
  }
  return null;
}

function lastCodePointStart(text: string, at: number): number {
  const low = text.charCodeAt(at - 1);
  const high = text.charCodeAt(at - 2);
  const pair = low >= 0xdc00 && low <= 0xdfff && high >= 0xd800 && high <= 0xdbff;
  return Math.max(0, at - (pair ? 2 : 1));
}

function nextCodePointEnd(text: string, at: number): number {
  const high = text.charCodeAt(at);
  const low = text.charCodeAt(at + 1);
  const pair = high >= 0xd800 && high <= 0xdbff && low >= 0xdc00 && low <= 0xdfff;
  return Math.min(text.length, at + (pair ? 2 : 1));
}
