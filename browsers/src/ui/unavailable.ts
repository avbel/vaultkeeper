/** What the popup says when the host refused the connection, by the host's reason. */
export interface Unavailable {
  text: string;
  hint: string;
}

const MESSAGES: Record<string, Unavailable> = {
  not_running: {
    text: "Vaultkeeper is not running.",
    hint: "Start the Vaultkeeper app, then try again.",
  },
  disabled: {
    text: "Browser integration is turned off.",
    hint: "Turn it on in Vaultkeeper under Settings, Browsers.",
  },
  version: {
    text: "Vaultkeeper and this extension do not match.",
    hint: "Update both to the latest version.",
  },
  busy: {
    text: "Vaultkeeper has too many browser connections.",
    hint: "Close other browser windows and try again.",
  },
  unverified_parent: {
    text: "Vaultkeeper could not verify this browser.",
    hint: "Settings → Browsers → Allow unverified browsers lets it connect, with weaker security.",
  },
};

export function unavailableMessage(reason: string): Unavailable | undefined {
  return Object.hasOwn(MESSAGES, reason) ? MESSAGES[reason] : undefined;
}
