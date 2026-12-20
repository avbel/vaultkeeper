import { t } from "../shared/i18n.ts";
import type { ToContent } from "../shared/messages.ts";

export const TOAST = {
  locked: t("toast_locked"),
  noLogin: t("toast_no_login"),
  noCard: t("toast_no_card"),
  notRunning: t("toast_not_running"),
  totpCopied: t("toast_totp_copied"),
  noForm: t("toast_no_form"),
  noCardForm: t("toast_no_card_form"),
  generic: t("toast_generic"),
  generated: t("toast_generated"),
  generatedPrivate: t("toast_generated_private"),
  generatedChanged: t("toast_generated_changed"),
  fieldTooShort: t("toast_field_too_short"),
  insecureGenerate: t("toast_insecure_generate"),
  updateApp: t("toast_update_app"),
  updateAppCard: t("toast_update_app_card"),
  generateFailed: t("toast_generate_failed"),
} as const;

export const MENU = {
  generate: t("menu_generate"),
  generateLabel: t("menu_generate_label"),
  fill: t("menu_fill"),
  fillLabel: t("menu_fill_label"),
  fillCardLabel: t("menu_fill_card_label"),
  newAccount: t("menu_new_account"),
  chooseLabel: t("menu_choose_label"),
} as const;

type FillErrorCode = Extract<ToContent, { kind: "fill_error" }>["code"];

export function toastForError(code: FillErrorCode): string {
  switch (code) {
    case "locked":
    case "logged_out":
      return TOAST.locked;
    case "cancelled":
    case "denied":
    case "no_login":
      return TOAST.noLogin;
    case "unavailable":
    case "offline":
      return TOAST.notRunning;
    default:
      return TOAST.generic;
  }
}

type CardFillErrorCode = Extract<ToContent, { kind: "card_fill_error" }>["code"];

export function toastForCardError(code: CardFillErrorCode): string {
  switch (code) {
    case "locked":
    case "logged_out":
      return TOAST.locked;
    case "cancelled":
    case "denied":
    case "no_login":
      return TOAST.noCard;
    case "unavailable":
    case "offline":
      return TOAST.notRunning;
    case "unknown_type":
      return TOAST.updateAppCard;
    default:
      return TOAST.generic;
  }
}

type GenerateErrorCode = Extract<ToContent, { kind: "generate_error" }>["code"];

export function toastForGenerateError(code: GenerateErrorCode): string {
  switch (code) {
    case "locked":
    case "logged_out":
      return TOAST.locked;
    case "unavailable":
    case "offline":
      return TOAST.notRunning;
    case "insecure_page":
      return TOAST.insecureGenerate;
    case "unknown_type":
      return TOAST.updateApp;
    default:
      return TOAST.generateFailed;
  }
}
