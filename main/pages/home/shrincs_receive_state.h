#ifndef SHRINCS_RECEIVE_STATE_H
#define SHRINCS_RECEIVE_STATE_H

#include <lvgl.h>

void shrincs_receive_state_page_create(lv_obj_t *parent,
                                       void (*return_cb)(void));
void shrincs_receive_state_page_show(void);
void shrincs_receive_state_page_hide(void);
void shrincs_receive_state_page_destroy(void);

#endif // SHRINCS_RECEIVE_STATE_H
