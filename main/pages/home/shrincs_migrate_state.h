#ifndef SHRINCS_MIGRATE_STATE_H
#define SHRINCS_MIGRATE_STATE_H

#include <lvgl.h>

void shrincs_migrate_state_page_create(lv_obj_t *parent,
                                       void (*return_cb)(void));
void shrincs_migrate_state_page_show(void);
void shrincs_migrate_state_page_hide(void);
void shrincs_migrate_state_page_destroy(void);

#endif // SHRINCS_MIGRATE_STATE_H
