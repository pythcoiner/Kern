#include "advanced_tools.h"
#include "../../core/shrincs_state.h"
#include "../../ui/dialog.h"
#include "../../ui/menu.h"
#include "../../ui/nav.h"
#include "../../ui/theme_widgets.h"
#include "../../utils/session_cleanup.h"
#include "bip85.h"
#include "shrincs_migrate_state.h"
#include "shrincs_receive_state.h"
#include <lvgl.h>
#include <string.h>

static struct {
  ui_menu_t *menu;
  lv_obj_t *screen;
  void (*return_callback)(void);
} s;

static void bip85_nav_create(lv_obj_t *parent, void (*return_cb)(void),
                             void *arg) {
  (void)arg;
  bip85_page_create(parent, return_cb, ui_nav_pop_to_root);
}

static const ui_page_ops_t bip85_ops = {
    .create = bip85_nav_create,
    .show = bip85_page_show,
    .hide = bip85_page_hide,
    .destroy = bip85_page_destroy,
};

static void bip85_cb(void) { ui_nav_push(&bip85_ops, NULL); }

UI_NAV_SIMPLE_OPS(shrincs_migrate_ops, shrincs_migrate_state_page);
UI_NAV_SIMPLE_OPS(shrincs_receive_ops, shrincs_receive_state_page);

static void shrincs_migrate_cb(void) {
  if (!shrincs_state_is_generated()) {
    dialog_show_error_timeout("This mnemonic was not generated on this device: "
                              "it has no SHRINCS state to migrate",
                              NULL, 0);
    return;
  }
  ui_nav_push(&shrincs_migrate_ops, NULL);
}

static void shrincs_receive_cb(void) {
  ui_nav_push(&shrincs_receive_ops, NULL);
}

static void back_cb(void) {
  void (*callback)(void) = s.return_callback;
  advanced_tools_page_hide();
  if (callback)
    callback();
}

void advanced_tools_page_create(lv_obj_t *parent, void (*return_cb)(void)) {
  session_cleanup_register(advanced_tools_page_destroy);
  if (!parent)
    return;

  s.return_callback = return_cb;
  s.screen = theme_create_page_container(parent);

  s.menu = ui_menu_create(s.screen, "Advanced Tools", back_cb);
  if (!s.menu) {
    lv_obj_del(s.screen);
    memset(&s, 0, sizeof(s));
    return;
  }

  ui_menu_add_entry(s.menu, "Derive BIP85>BIP39", bip85_cb);
  ui_menu_add_entry(s.menu, "Migrate SHRINCS State", shrincs_migrate_cb);
  ui_menu_add_entry(s.menu, "Receive SHRINCS State", shrincs_receive_cb);
  ui_menu_show(s.menu);
}

void advanced_tools_page_show(void) {
  ui_show(s.screen);
  ui_menu_show(s.menu);
}

void advanced_tools_page_hide(void) {
  ui_hide(s.screen);
  ui_menu_hide(s.menu);
}

void advanced_tools_page_destroy(void) {
  session_cleanup_unregister(advanced_tools_page_destroy);
  if (s.menu)
    ui_menu_destroy(s.menu);
  if (s.screen)
    lv_obj_del(s.screen);
  memset(&s, 0, sizeof(s));
}
