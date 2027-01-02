import { t } from "../shared/i18n.ts";

/** What the popup says when the host refused the connection, by the host's reason. */
export interface Unavailable {
  text: string;
  hint: string;
}

const MESSAGES: Record<string, Unavailable> = {
  not_running: {
    text: t("unavailable_not_running_text"),
    hint: t("unavailable_not_running_hint"),
  },
  disabled: {
    text: t("unavailable_disabled_text"),
    hint: t("unavailable_disabled_hint"),
  },
  version: {
    text: t("unavailable_version_text"),
    hint: t("unavailable_version_hint"),
  },
  busy: {
    text: t("unavailable_busy_text"),
    hint: t("unavailable_busy_hint"),
  },
  unverified_parent: {
    text: t("unavailable_unverified_parent_text"),
    hint: t("unavailable_unverified_parent_hint"),
  },
  app_unreadable: {
    text: t("unavailable_app_unreadable_text"),
    hint: t("unavailable_app_unreadable_hint"),
  },
  untrusted_daemon: {
    text: t("unavailable_untrusted_daemon_text"),
    hint: t("unavailable_untrusted_daemon_hint"),
  },
  untrusted_extension: {
    text: t("unavailable_untrusted_extension_text"),
    hint: t("unavailable_untrusted_extension_hint"),
  },
};

export function unavailableMessage(reason: string): Unavailable | undefined {
  return Object.hasOwn(MESSAGES, reason) ? MESSAGES[reason] : undefined;
}
