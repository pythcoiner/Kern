#include "shrincs_receive_state.h"
#include "../../core/settings.h"
#include "../../core/shrincs_migrate.h"
#include "../../ui/dialog.h"
#include "../../ui/input_helpers.h"
#include "../../ui/qr_widget.h"
#include "../../ui/theme.h"
#include "../../ui/theme_widgets.h"
#include "../../utils/session_cleanup.h"
#include "../shared/qr_scanner.h"
#include "bbqr.h"
#include <lvgl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static struct {
  lv_obj_t *screen;
  void (*return_callback)(void);
  /* the ephemeral key, alive while the page is */
  shrincs_migrate_receiver_t *receiver;
} s;

static void leave(void) {
  if (s.return_callback)
    s.return_callback();
}

static void leave_cb(void *user_data) {
  (void)user_data;
  leave();
}

static void back_cb(lv_event_t *e) {
  (void)e;
  leave();
}

static void show_result(shrincs_migrate_result_t result, size_t records) {
  char message[96];
  switch (result) {
  case SHRINCS_MIGRATE_OK:
    snprintf(message, sizeof(message),
             "Received the signing state of %u key%s.", (unsigned)records,
             records == 1 ? "" : "s");
    dialog_show_info("SHRINCS State", message, leave_cb, NULL,
                     DIALOG_STYLE_OVERLAY);
    return;
  case SHRINCS_MIGRATE_INVALID:
    dialog_show_error_timeout("Not a SHRINCS state package",
                              shrincs_receive_state_page_show, 0);
    return;
  case SHRINCS_MIGRATE_REJECTED:
    dialog_show_error_timeout(
        "This package is for another mnemonic or another request",
        shrincs_receive_state_page_show, 0);
    return;
  default:
    dialog_show_error_timeout("Failed to save the SHRINCS state",
                              shrincs_receive_state_page_show, 0);
    return;
  }
}

static void return_from_scanner_cb(void) {
  size_t len = 0;
  char *content = qr_scanner_get_completed_content_with_len(&len);
  qr_scanner_page_destroy();
  if (!content) {
    shrincs_receive_state_page_show();
    return;
  }
  size_t records = 0;
  /* a failed import keeps the key: the request stays valid for a retry */
  shrincs_migrate_result_t result = shrincs_migrate_receive(
      &s.receiver, (const uint8_t *)content, len, &records);
  free(content);
  show_result(result, records);
}

static void scan_cb(lv_event_t *e) {
  (void)e;
  shrincs_receive_state_page_hide();
  qr_scanner_page_create(NULL, return_from_scanner_cb);
  qr_scanner_page_show();
}

/* The request as the single part of a BBQr */
static bool create_request_qr(lv_obj_t *title, const uint8_t *request,
                              size_t len) {
  BBQrParts *parts =
      bbqr_encode(request, len, BBQR_TYPE_BINARY, settings_get_qr_density());
  if (!parts || parts->count != 1) {
    bbqr_parts_free(parts);
    return false;
  }
  const int32_t border = 10;
  int32_t size = theme_min_dim() * 45 / 100;
  lv_obj_t *qr = qr_create_optimal(s.screen, size, parts->parts[0]);
  bbqr_parts_free(parts);
  if (!qr)
    return false;
  lv_obj_set_style_border_color(qr, lv_color_white(), 0);
  lv_obj_set_style_border_width(qr, border, 0);
  lv_obj_align(qr, LV_ALIGN_CENTER, 0, 0);

  lv_obj_t *hint = theme_create_label(
      s.screen, "Scan this request on the source device, then its package.",
      true);
  lv_obj_set_width(hint, LV_PCT(90));
  lv_label_set_long_mode(hint, LV_LABEL_LONG_WRAP);
  lv_obj_set_style_text_align(hint, LV_TEXT_ALIGN_CENTER, 0);
  lv_obj_align_to(hint, title, LV_ALIGN_OUT_BOTTOM_MID, 0,
                  theme_default_padding());
  return true;
}

void shrincs_receive_state_page_create(lv_obj_t *parent,
                                       void (*return_cb)(void)) {
  session_cleanup_register(shrincs_receive_state_page_destroy);
  if (!parent)
    return;

  s.return_callback = return_cb;
  s.screen = theme_create_page_container(parent);
  lv_obj_t *title = theme_create_page_title(s.screen, "Receive SHRINCS State");
  ui_create_back_button(s.screen, back_cb);

  uint8_t request[SHRINCS_MIGRATE_REQUEST_LEN];
  s.receiver = shrincs_migrate_receiver_new(request);
  if (!s.receiver || !create_request_qr(title, request, sizeof(request))) {
    dialog_show_error_timeout("Failed to create the request", leave, 0);
    return;
  }

  int32_t pad = theme_default_padding();
  lv_obj_t *scan_btn = theme_create_button(s.screen, "Scan Package", true);
  lv_obj_set_size(scan_btn, LV_PCT(60), theme_min_touch_size());
  lv_obj_align(scan_btn, LV_ALIGN_BOTTOM_MID, 0, -pad);
  lv_obj_add_event_cb(scan_btn, scan_cb, LV_EVENT_CLICKED, NULL);
}

void shrincs_receive_state_page_show(void) { ui_show(s.screen); }

void shrincs_receive_state_page_hide(void) { ui_hide(s.screen); }

void shrincs_receive_state_page_destroy(void) {
  session_cleanup_unregister(shrincs_receive_state_page_destroy);
  shrincs_migrate_receiver_free(s.receiver);
  if (s.screen)
    lv_obj_del(s.screen);
  memset(&s, 0, sizeof(s));
}
