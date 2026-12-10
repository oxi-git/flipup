#pragma once

#include <furi.h>
#include <furi_hal.h>
#include <gui/gui.h>
#include <gui/view_dispatcher.h>
#include <gui/scene_manager.h>
#include <gui/modules/popup.h>
#include <gui/modules/text_input.h>
#include <gui/modules/widget.h>
#include <gui/modules/submenu.h>
#include <notification/notification_messages.h>
#include <nfc/nfc.h>
#include <nfc/nfc_device.h>
#include <nfc/protocols/mf_classic/mf_classic.h>
#include <nfc/protocols/mf_classic/mf_classic_poller.h>
#include <nfc/protocols/mf_classic/mf_classic_poller_sync.h>
#include <nfc/protocols/st25tb/st25tb.h>
#include <nfc/protocols/st25tb/st25tb_poller_sync.h>
#include "coges.h"

// Value block layout (Sector 1, blocks 4/5/6)
// byte[0]   = transaction counter
// byte[5:6] = balance in cents, little-endian
#define VALUE_SECTOR      1
#define VALUE_BLOCK_A     4
#define VALUE_BLOCK_B     5
#define VALUE_BLOCK_C     6
#define BALANCE_OFFSET    5   // byte index of LE16 balance
#define COUNTER_OFFSET    0

#define MAX_CREDIT_CENTS  9999  // 99.99 EUR max
#define TEXT_INPUT_LEN    6     // "9999\0" + margin

#define VALUE_BLOCK_COUNT 3     // blocks 4,5,6

typedef enum {
    AppSceneMenu,         // entry scene: choose card type
    AppSceneReading,      // waits for card and reads it
    AppSceneShowBalance,
    AppSceneInputCredit,
    AppSceneWriting,
    AppSceneDone,
    AppSceneError,
    AppSceneCogesMenu,    // Coges sub-menu: Edit / Init
    AppSceneConfirmReset, // confirm factory reset
    AppSceneCount,
} AppScene;

typedef enum {
    AppViewSubmenu,
    AppViewWidget,
    AppViewPopup,
    AppViewTextInput,
    AppViewCount,
} AppView;

typedef enum {
    CardMifare,   // Mifare Classic 1K wallet
    CardCoges,    // Coges MyKey (ST25TB / SRIX4K)
} AppCardType;

// Custom event ids. Start at 100 so they never collide with GuiButtonType
// values (Left=0, Center=1, Right=2) which are also sent as custom events.
typedef enum {
    AppEventReadDone = 100,
    AppEventReadFailed,      // read/comm failure after a card was seen
    AppEventKeysFailed,      // card present but keys/crypto not recognized
    AppEventWriteDone,
    AppEventWriteFailed,
    AppEventInputConfirmed,
    AppEventPopupBack,       // popup timeout / dismiss
    AppEventMenuMifare,      // submenu: Mifare selected
    AppEventMenuCoges,       // submenu: Coges selected
    AppEventCogesEdit,       // Coges menu: Edit credit
    AppEventCogesInit,       // Coges menu: Init new card
    AppEventWriteProgress,   // write worker: progress update
} AppEvent;

typedef struct {
    // Flipper services
    Gui*             gui;
    ViewDispatcher*  view_dispatcher;
    SceneManager*    scene_manager;
    NotificationApp* notifications;
    Nfc*             nfc;
    NfcDevice*       nfc_device;

    // UI modules
    Widget*          widget;
    Popup*           popup;
    TextInput*       text_input;
    Submenu*         submenu;

    // Worker thread (NFC read/write run off the GUI thread)
    FuriThread*      worker;
    volatile bool    worker_running;   // cleared to request cancellation

    // Which card system is being edited
    AppCardType      card_type;

    // -- Mifare Classic wallet state --
    MfClassicBlock   value_block[VALUE_BLOCK_COUNT]; // blocks 4,5,6 (index 0,1,2)
    MfClassicKey     sector_key;        // key for sector 1, found at runtime
    MfClassicKeyType key_type;
    bool             key_known;
    uint8_t          current_counter;
    uint8_t          cur_idx;           // 0..2 index into value_block[] with highest counter
    uint8_t          prev_idx;          // 0..2 index with lowest counter

    // -- Coges MyKey (ST25TB) state --
    St25tbData*      st25tb_data;       // raw card read (original blocks)
    CogesKey         coges;             // decoded MyKey (mikai-order blocks + key)
    uint64_t         card_uid;          // card UID for display

    // -- Shared, protocol-agnostic --
    uint16_t         current_balance;   // cents
    uint16_t         previous_balance;  // cents

    // Input
    char             input_buf[TEXT_INPUT_LEN];
    uint16_t         new_balance;       // cents
    bool             do_reset;          // true = factory-reset ("Init new card") flow

    // Error message
    const char*      error_msg;
    bool             input_error;       // error from input validation (route back to InputCredit)

    // Write progress (updated by worker, read by UI thread)
    volatile uint8_t write_progress;     // 0..num_blocks
    volatile uint8_t write_total;        // total blocks to write
} App;

// Scene handlers — declared here, defined in scenes.c
extern const SceneManagerHandlers app_scene_handlers;

// scene_menu
void scene_menu_on_enter(void* ctx);
bool scene_menu_on_event(void* ctx, SceneManagerEvent event);
void scene_menu_on_exit(void* ctx);

// scene_reading
void scene_reading_on_enter(void* ctx);
bool scene_reading_on_event(void* ctx, SceneManagerEvent event);
void scene_reading_on_exit(void* ctx);

// scene_show_balance
void scene_show_balance_on_enter(void* ctx);
bool scene_show_balance_on_event(void* ctx, SceneManagerEvent event);
void scene_show_balance_on_exit(void* ctx);

// scene_input_credit
void scene_input_credit_on_enter(void* ctx);
bool scene_input_credit_on_event(void* ctx, SceneManagerEvent event);
void scene_input_credit_on_exit(void* ctx);

// scene_writing
void scene_writing_on_enter(void* ctx);
bool scene_writing_on_event(void* ctx, SceneManagerEvent event);
void scene_writing_on_exit(void* ctx);

// scene_done
void scene_done_on_enter(void* ctx);
bool scene_done_on_event(void* ctx, SceneManagerEvent event);
void scene_done_on_exit(void* ctx);

// scene_error
void scene_error_on_enter(void* ctx);
bool scene_error_on_event(void* ctx, SceneManagerEvent event);
void scene_error_on_exit(void* ctx);

// scene_coges_menu
void scene_coges_menu_on_enter(void* ctx);
bool scene_coges_menu_on_event(void* ctx, SceneManagerEvent event);
void scene_coges_menu_on_exit(void* ctx);

// scene_confirm_reset
void scene_confirm_reset_on_enter(void* ctx);
bool scene_confirm_reset_on_event(void* ctx, SceneManagerEvent event);
void scene_confirm_reset_on_exit(void* ctx);

// helpers
void app_decode_value_blocks(App* app);
void app_patch_value_blocks(App* app, uint16_t new_cents);
uint8_t app_phys_block(uint8_t idx);
