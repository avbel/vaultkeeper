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
};

/**
 * Only a Chromium-based browser can be let in unverified; a Firefox the app cannot verify
 * stays out whatever the settings say, so it is not sent looking for the switch.
 */
export function unavailableMessage(reason: string, firefox: boolean): Unavailable | undefined {
  if (reason === "unverified_parent") {
    return {
      text: "Vaultkeeper could not verify this browser.",
      hint: firefox
        ? "Use Firefox as installed from mozilla.org or your distribution's package."
        : "Settings → Browsers → Allow unverified browsers lets it connect, with weaker security.",
    };
  }
  return MESSAGES[reason];
}
