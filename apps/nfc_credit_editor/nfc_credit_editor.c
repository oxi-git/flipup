#include "nfc_credit_editor.h"
#include <stdlib.h>
#include <string.h>

// ─── Value block helpers ──────────────────────────────────────────────────────

static uint16_t block_balance(const MfClassicBlock* b) {
    return (uint16_t)b->data[BALANCE_OFFSET] |
           ((uint16_t)b->data[BALANCE_OFFSET + 1] << 8);
}

static uint8_t block_counter(const MfClassicBlock* b) {
    return b->data[COUNTER_OFFSET];
}

// Map value_block[] index (0..2) back to physical block number (4..6).
uint8_t app_phys_block(uint8_t idx) {
    return VALUE_BLOCK_A + idx;
}

void app_decode_value_blocks(App* app) {
    uint8_t cur_cnt  = 0;
    uint8_t prev_cnt = 0xFF;
    uint8_t cur_i    = 0;
    uint8_t prev_i   = 0;

    for(uint8_t i = 0; i < VALUE_BLOCK_COUNT; i++) {
        uint8_t cnt = block_counter(&app->value_block[i]);
        if(i == 0 || cnt > cur_cnt) {
            cur_cnt = cnt;
            cur_i   = i;
        }
        if(i == 0 || cnt < prev_cnt) {
            prev_cnt = cnt;
            prev_i   = i;
        }
    }

    app->cur_idx          = cur_i;
    app->prev_idx         = prev_i;
    app->current_counter  = cur_cnt;
    app->current_balance  = block_balance(&app->value_block[cur_i]);
    app->previous_balance = block_balance(&app->value_block[prev_i]);
}

// Rewrite the three value blocks the way a real terminal does:
// the copy that held the old "current" balance becomes the new "previous"
// (counter kept, balance kept), the other two get the new balance and an
// incremented counter. Checksum byte [15] and MAC [7:10] are left untouched.
void app_patch_value_blocks(App* app, uint16_t new_cents) {
    uint8_t  new_cnt = (app->current_counter + 1) & 0xFF;
    uint16_t old_bal = app->current_balance;

    for(uint8_t i = 0; i < VALUE_BLOCK_COUNT; i++) {
        MfClassicBlock* b = &app->value_block[i];
        if(i == app->prev_idx) {
            b->data[COUNTER_OFFSET]     = app->current_counter;
            b->data[BALANCE_OFFSET]     = old_bal & 0xFF;
            b->data[BALANCE_OFFSET + 1] = (old_bal >> 8) & 0xFF;
        } else {
            b->data[COUNTER_OFFSET]     = new_cnt;
            b->data[BALANCE_OFFSET]     = new_cents & 0xFF;
            b->data[BALANCE_OFFSET + 1] = (new_cents >> 8) & 0xFF;
        }
    }
}

// ─── Scene table ─────────────────────────────────────────────────────────────

static void (*const on_enter_handlers[])(void*) = {
    scene_menu_on_enter,
    scene_reading_on_enter,
    scene_show_balance_on_enter,
    scene_input_credit_on_enter,
    scene_writing_on_enter,
    scene_done_on_enter,
    scene_error_on_enter,
    scene_coges_menu_on_enter,
    scene_confirm_reset_on_enter,
};

static bool (*const on_event_handlers[])(void*, SceneManagerEvent) = {
    scene_menu_on_event,
    scene_reading_on_event,
    scene_show_balance_on_event,
    scene_input_credit_on_event,
    scene_writing_on_event,
    scene_done_on_event,
    scene_error_on_event,
    scene_coges_menu_on_event,
    scene_confirm_reset_on_event,
};

static void (*const on_exit_handlers[])(void*) = {
    scene_menu_on_exit,
    scene_reading_on_exit,
    scene_show_balance_on_exit,
    scene_input_credit_on_exit,
    scene_writing_on_exit,
    scene_done_on_exit,
    scene_error_on_exit,
    scene_coges_menu_on_exit,
    scene_confirm_reset_on_exit,
};

const SceneManagerHandlers app_scene_handlers = {
    .on_enter_handlers = on_enter_handlers,
    .on_event_handlers = on_event_handlers,
    .on_exit_handlers  = on_exit_handlers,
    .scene_num         = AppSceneCount,
};

// ─── ViewDispatcher callback ──────────────────────────────────────────────────

static bool app_custom_event_callback(void* ctx, uint32_t event) {
    App* app = ctx;
    return scene_manager_handle_custom_event(app->scene_manager, event);
}

static bool app_back_event_callback(void* ctx) {
    App* app = ctx;
    return scene_manager_handle_back_event(app->scene_manager);
}

// ─── Entry point ─────────────────────────────────────────────────────────────

int32_t nfc_credit_editor_app(void* p) {
    UNUSED(p);

    App* app = malloc(sizeof(App));
    memset(app, 0, sizeof(App));

    app->gui           = furi_record_open(RECORD_GUI);
    app->notifications = furi_record_open(RECORD_NOTIFICATION);
    app->nfc           = nfc_alloc();
    app->nfc_device    = nfc_device_alloc();
    app->st25tb_data   = st25tb_alloc();

    // UI
    app->scene_manager   = scene_manager_alloc(&app_scene_handlers, app);
    app->view_dispatcher = view_dispatcher_alloc();
    view_dispatcher_set_event_callback_context(app->view_dispatcher, app);
    view_dispatcher_set_custom_event_callback(app->view_dispatcher, app_custom_event_callback);
    view_dispatcher_set_navigation_event_callback(app->view_dispatcher, app_back_event_callback);

    app->widget     = widget_alloc();
    app->popup      = popup_alloc();
    app->text_input = text_input_alloc();
    app->submenu    = submenu_alloc();

    view_dispatcher_add_view(app->view_dispatcher, AppViewSubmenu,
                             submenu_get_view(app->submenu));
    view_dispatcher_add_view(app->view_dispatcher, AppViewWidget,
                             widget_get_view(app->widget));
    view_dispatcher_add_view(app->view_dispatcher, AppViewPopup,
                             popup_get_view(app->popup));
    view_dispatcher_add_view(app->view_dispatcher, AppViewTextInput,
                             text_input_get_view(app->text_input));

    view_dispatcher_attach_to_gui(app->view_dispatcher, app->gui, ViewDispatcherTypeFullscreen);

    scene_manager_next_scene(app->scene_manager, AppSceneMenu);
    view_dispatcher_run(app->view_dispatcher);

    // Cleanup
    view_dispatcher_remove_view(app->view_dispatcher, AppViewSubmenu);
    view_dispatcher_remove_view(app->view_dispatcher, AppViewWidget);
    view_dispatcher_remove_view(app->view_dispatcher, AppViewPopup);
    view_dispatcher_remove_view(app->view_dispatcher, AppViewTextInput);

    submenu_free(app->submenu);
    widget_free(app->widget);
    popup_free(app->popup);
    text_input_free(app->text_input);
    view_dispatcher_free(app->view_dispatcher);
    scene_manager_free(app->scene_manager);

    st25tb_free(app->st25tb_data);
    nfc_device_free(app->nfc_device);
    nfc_free(app->nfc);
    furi_record_close(RECORD_NOTIFICATION);
    furi_record_close(RECORD_GUI);
    free(app);

    return 0;
}
