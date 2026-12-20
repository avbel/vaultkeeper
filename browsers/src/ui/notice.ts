import { t } from "../shared/i18n.ts";
import type { PopupFillReply, PopupRequest } from "../shared/popup.ts";

export const NOTICE_NO_FORM = t("notice_no_form");
export const NOTICE_NO_CARD_FORM = t("notice_no_card_form");
export const NOTICE_UNREACHABLE = t("notice_unreachable");
export const NOTICE_NO_RESPONSE = t("notice_no_response");
// Neutral on purpose: an unlock the user dismissed in the app fails the same way as a lost one.
export const NOTICE_FAILED = t("notice_failed");

function fillNotice(reply: PopupFillReply | undefined, noForm: string): string | null {
  if (!reply) {
    return NOTICE_NO_RESPONSE;
  }
  if (!reply.ok) {
    return NOTICE_UNREACHABLE;
  }
  return reply.found ? null : noForm;
}

/** What the popup says after `request` got `reply`; null when it succeeded. */
export function replyNotice(request: PopupRequest, reply: unknown): string | null {
  if (request.kind === "popup_fill") {
    return fillNotice(reply as PopupFillReply | undefined, NOTICE_NO_FORM);
  }
  if (request.kind === "popup_fill_card") {
    return fillNotice(reply as PopupFillReply | undefined, NOTICE_NO_CARD_FORM);
  }
  return (reply as { ok?: unknown } | null | undefined)?.ok === false ? NOTICE_FAILED : null;
}
