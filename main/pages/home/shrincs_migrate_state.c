#include "shrincs_migrate_state.h"
#include "../../core/pin.h"
#include "../../core/settings.h"
#include "../../core/shrincs_migrate.h"
#include "../../ui/dialog.h"
#include "../../ui/input_helpers.h"
#include "../../ui/theme.h"
#include "../../ui/theme_widgets.h"
#include "../../utils/session_cleanup.h"
#include "../shared/qr_scanner.h"
#include "../shared/qr_viewer.h"
#include "bbqr.h"
#include <lvgl.h>
#include <stdlib.h>
#include <string.h>

static struct {
  lv_obj_t *screen;
  void (*return_callback)(void);
  uint8_t request[SHRINCS_MIGRATE_REQUEST_LEN];
} s;

static void leave(void) {
  if (s.return_callback)
    s.return_callback();
}

static void back_cb(lv_event_t *e) {
  (void)e;
  leave();
}

/* The package is out: this device keeps nothing */
static void package_done_cb(void) { pin_wipe_all(); }

static void show_package(uint8_t *package, size_t len) {
  BBQrParts *parts =
      bbqr_encode(package, len, BBQR_TYPE_BINARY, settings_get_qr_density());
  free(package);
  if (!parts || !qr_viewer_page_create_with_bbqr_parts(
                    lv_screen_active(), parts, "SHRINCS State Package",
                    package_done_cb)) {
    dialog_show_error_timeout(
        "Failed to display the package, the SHRINCS state is lost", leave, 0);
    return;
  }
  shrincs_migrate_state_page_hide();
  qr_viewer_page_show();
}

static void confirm_cb(bool confirmed, void *user_data) {
  (void)user_data;
  if (!confirmed)
    return;
  uint8_t *package = NULL;
  size_t len = 0;
  shrincs_migrate_result_t result =
      shrincs_migrate_send(s.request, sizeof(s.request), &package, &len);
  switch (result) {
  case SHRINCS_MIGRATE_OK:
    show_package(package, len);
    return;
  case SHRINCS_MIGRATE_NOT_GENERATED:
    dialog_show_error_timeout("This mnemonic was not generated on this device",
                              leave, 0);
    return;
  default:
    dialog_show_error_timeout("Failed to migrate the SHRINCS state", leave, 0);
    return;
  }
}

static void return_from_scanner_cb(void) {
  size_t len = 0;
  uint8_t pubkey[EC_PUBLIC_KEY_LEN];
  char *content = qr_scanner_get_completed_content_with_len(&len);
  qr_scanner_page_destroy();
  shrincs_migrate_state_page_show();
  if (!content)
    return;
  bool valid =
      shrincs_migrate_request_decode((const uint8_t *)content, len, pubkey);
  if (valid)
    memcpy(s.request, content, sizeof(s.request));
  free(content);
  if (!valid) {
    dialog_show_error_timeout("Not a SHRINCS state request", NULL, 0);
    return;
  }
  dialog_show_danger_confirm(
      "This device is wiped when you leave the package. If the destination "
      "does not import it, the SHRINCS state is lost.\nContinue?",
      confirm_cb, NULL, DIALOG_STYLE_OVERLAY);
}

static void scan_cb(lv_event_t *e) {
  (void)e;
  shrincs_migrate_state_page_hide();
  qr_scanner_page_create(NULL, return_from_scanner_cb);
  qr_scanner_page_show();
}

void shrincs_migrate_state_page_create(lv_obj_t *parent,
                                       void (*return_cb)(void)) {
  session_cleanup_register(shrincs_migrate_state_page_destroy);
  if (!parent)
    return;

  s.return_callback = return_cb;
  s.screen = theme_create_page_container(parent);
  theme_create_page_title(s.screen, "Migrate SHRINCS State");
  ui_create_back_button(s.screen, back_cb);

  lv_obj_t *hint = theme_create_label(
      s.screen,
      "Moves the SHRINCS signing state of this mnemonic to a device loaded "
      "with the same mnemonic, then wipes this device.\n\nScan the request "
      "shown by the destination device.",
      false);
  lv_obj_set_width(hint, LV_PCT(90));
  lv_label_set_long_mode(hint, LV_LABEL_LONG_WRAP);
  lv_obj_set_style_text_align(hint, LV_TEXT_ALIGN_CENTER, 0);
  lv_obj_align(hint, LV_ALIGN_CENTER, 0, 0);

  int32_t pad = theme_default_padding();
  lv_obj_t *scan_btn = theme_create_button(s.screen, "Scan Request", true);
  lv_obj_set_size(scan_btn, LV_PCT(60), theme_min_touch_size());
  lv_obj_align(scan_btn, LV_ALIGN_BOTTOM_MID, 0, -pad);
  lv_obj_add_event_cb(scan_btn, scan_cb, LV_EVENT_CLICKED, NULL);
}

void shrincs_migrate_state_page_show(void) { ui_show(s.screen); }

void shrincs_migrate_state_page_hide(void) { ui_hide(s.screen); }

void shrincs_migrate_state_page_destroy(void) {
  session_cleanup_unregister(shrincs_migrate_state_page_destroy);
  if (s.screen)
    lv_obj_del(s.screen);
  memset(&s, 0, sizeof(s));
}
