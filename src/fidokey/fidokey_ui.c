#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fidokey_display.h"
#include "pico_keys.h"
#include "apdu.h"
#include "crypto_utils.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/sha256.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "fido.h"
#include "files.h"
#include "credential.h"
#include "ctap.h"
#include "hid/ctap_hid.h"

extern void init_fido(void);
extern file_t *ef_pin;
extern uint8_t new_pin_mismatches;
extern bool needs_power_cycle;
/* Shared with the USB task; force fresh reads across ESP32 cores. */

extern int load_keydev(uint8_t key[32]);
extern int encrypt_keydev_f1(const uint8_t keydev[32]);
extern int check_keydev_encrypted(const uint8_t pin_token[32]);
extern int resetPinUvAuthToken(void);
extern int resetPersistentPinUvAuthToken(void);

extern bool fidokey_presence_init(void);
extern bool fidokey_presence_is_pending(void);
extern void fidokey_presence_confirm(void);
extern void fidokey_presence_cancel(void);

#define FK_VISIBLE_KEYS 10
#define FK_PIN_MAX 63
#define FK_STATUS_MS 2600
#define FK_PRESENCE_HOLD_MS 1000
#define FK_PRESENCE_REDRAW_MS 50
#define FK_WORKFLOW_SETTLE_MS 500
#define FK_WRONG_PIN_NOTICE_MS 1400
#define FK_LIST_TOP 40
#define FK_LIST_ROW_HEIGHT 16
#define FK_LIST_ROW_GAP 6
#define FK_FOOTER_TOP 272

typedef struct {
    uint16_t credential_fid;
    uint16_t rp_fid;
    uint8_t credential_count;
    char rp_id[64];
} fk_key_item_t;

typedef enum {
    FK_VIEW_KEYS, FK_VIEW_SETTINGS, FK_VIEW_DELETE_CONFIRM,
    FK_VIEW_RESET_CONFIRM, FK_VIEW_PIN, FK_VIEW_STATUS
} fk_view_t;

typedef enum { FK_PIN_ACTION_DELETE, FK_PIN_ACTION_RESET, FK_PIN_ACTION_CHANGE } fk_pin_action_t;
typedef enum { FK_PIN_STAGE_CURRENT, FK_PIN_STAGE_NEW, FK_PIN_STAGE_REPEAT } fk_pin_stage_t;
typedef enum {
    FK_STATUS_CONFIRM, FK_STATUS_ENTER_PIN, FK_STATUS_PROCESSING,
    FK_STATUS_SUCCESS, FK_STATUS_WRONG_PIN, FK_STATUS_CANCELLED,
    FK_STATUS_ERROR, FK_STATUS_BLOCKED
} fk_status_t;

typedef enum {
    FK_CTAP_EVENT_START,
    FK_CTAP_EVENT_FINISH,
    FK_CTAP_EVENT_CANCEL
} fk_ctap_event_type_t;

typedef struct {
    uint8_t type;
    uint8_t command;
    uint8_t subcommand;
    uint8_t permissions;
    uint8_t status;
} fk_ctap_event_t;

#define FK_CTAP_EVENT_CAPACITY 32

static fk_view_t view = FK_VIEW_KEYS;
static fk_view_t return_view = FK_VIEW_KEYS;
static fk_pin_action_t pin_action;
static fk_pin_stage_t pin_stage;
static fk_status_t status_screen;
static fk_key_item_t key_items[MAX_RESIDENT_CREDENTIALS];
static size_t key_count, key_scroll, pin_length;
static uint16_t selected_fid;
static uint16_t selected_rp_fid;
static char pin_input[FK_PIN_MAX + 1], new_pin[FK_PIN_MAX + 1];
static uint8_t pending_old_pin_hash[16];
static uint32_t status_started, last_touch_ms;
static bool touch_was_down, status_dirty;
static int touch_start_x, touch_start_y, touch_last_x, touch_last_y;
static bool startup_display_ready;
static bool presence_prompt_active;
static bool presence_touch_active;
static bool presence_touch_ignore_until_release;
static bool presence_confirmed;
static uint32_t presence_touch_started;
static uint32_t presence_last_redraw;
static bool pending_old_pin_legacy;
static bool workflow_active;
static bool pin_challenge_active;
static bool pin_token_ready;
static bool pin_management_workflow;
static bool cancel_latched;
static bool terminal_status_pending;
static fk_status_t pending_terminal_status;
static uint32_t workflow_last_activity;
static bool wrong_pin_notice_pending;
static uint32_t wrong_pin_notice_started;

static fk_ctap_event_t fk_ctap_events[FK_CTAP_EVENT_CAPACITY];
static uint8_t fk_ctap_event_head;
static uint8_t fk_ctap_event_tail;
static portMUX_TYPE fk_ctap_event_mux = portMUX_INITIALIZER_UNLOCKED;
static bool ctap_request_in_progress;
static uint8_t current_ctap_command;
static uint8_t current_ctap_subcommand;
static uint8_t current_ctap_permissions;
static bool host_cancel_requested;

static size_t utf8_chars(const char *text)
{
    size_t count = 0;
    for (const unsigned char *p = (const unsigned char *)text; *p; ++p) {
        if ((*p & 0xC0) != 0x80) count++;
    }
    return count;
}

static void draw_center_in(int x0, int x1, int y, const char *text, uint16_t color, uint8_t scale)
{
    int width = (int)utf8_chars(text) * 8 * scale;
    fk_display_draw_text(x0 + ((x1 - x0) - width) / 2, y, text, color, scale);
}

static void draw_button(int x, int y, int width, int height, uint16_t background, const char *label)
{
    fk_display_fill_rect(x, y, width, height, background);
    fk_display_draw_rect(x, y, width, height, FK_COLOR_WHITE);
    int text_width = (int)utf8_chars(label) * 8;
    fk_display_draw_text(x + (width - text_width) / 2, y + (height - 12) / 2,
                         label, FK_COLOR_WHITE, 1);
}


static void draw_footer(void)
{
    fk_display_fill_rect(0, FK_FOOTER_TOP, FK_DISPLAY_WIDTH,
                         FK_DISPLAY_HEIGHT - FK_FOOTER_TOP, FK_COLOR_BLACK);
    fk_display_draw_rect(0, FK_FOOTER_TOP, FK_DISPLAY_WIDTH,
                         FK_DISPLAY_HEIGHT - FK_FOOTER_TOP, FK_COLOR_WHITE);

    /* Temporary navigation placeholders: Settings on the left, Keys on the right. */
    fk_display_fill_rect(15, 282, 30, 30, FK_COLOR_RED);
    fk_display_fill_rect(187, 282, 30, 30, FK_COLOR_GREEN);
}

static void scan_resident_keys(void)
{
    key_count = 0;

    size_t rp_records = 0;
    size_t credential_records = 0;

    /*
     * EF_RP layout: credential count (1 byte), RP ID hash (32 bytes),
     * then the UTF-8 RP ID. EF_CRED starts with the same 32-byte hash,
     * followed by the 42-byte resident-key marker and encrypted credential.
     *
     * Enumerate RP records first, then associate only valid resident
     * credentials. This avoids treating ordinary non-resident credentials
     * as saved passkeys and uses the exact layout written by credential_store().
     */
    for (uint16_t rp_index = 0; rp_index < MAX_RESIDENT_CREDENTIALS; ++rp_index) {
        file_t *rp_file = search_dynamic_file((uint16_t)(EF_RP + rp_index));
        if (!file_has_data(rp_file) || file_get_size(rp_file) <= 33) {
            continue;
        }

        const uint8_t *rp_data = file_get_data(rp_file);
        if (rp_data == NULL || rp_data[0] == 0) {
            continue;
        }
        rp_records++;

        const uint8_t *rp_hash = rp_data + 1;
        size_t rp_id_len = file_get_size(rp_file) - 33;
        if (rp_id_len == 0) {
            continue;
        }

        for (uint16_t credential_index = 0;
             credential_index < MAX_RESIDENT_CREDENTIALS;
             ++credential_index) {
            file_t *credential_file =
                search_dynamic_file((uint16_t)(EF_CRED + credential_index));
            if (!file_has_data(credential_file) ||
                file_get_size(credential_file) < 32 + CRED_RESIDENT_LEN) {
                continue;
            }

            const uint8_t *credential_data = file_get_data(credential_file);
            if (credential_data == NULL ||
                memcmp(credential_data, rp_hash, 32) != 0) {
                continue;
            }

            credential_records++;
            if (!credential_is_resident(credential_data + 32,
                                        file_get_size(credential_file) - 32)) {
                continue;
            }

            if (key_count >= sizeof(key_items) / sizeof(key_items[0])) {
                break;
            }

            fk_key_item_t *item = &key_items[key_count++];
            memset(item, 0, sizeof(*item));
            item->credential_fid = credential_file->fid;
            item->rp_fid = rp_file->fid;
            item->credential_count = rp_data[0];

            size_t copy_len = rp_id_len;
            if (copy_len >= sizeof(item->rp_id)) {
                copy_len = sizeof(item->rp_id) - 1;
            }
            memcpy(item->rp_id, rp_data + 33, copy_len);
            item->rp_id[copy_len] = '\0';
        }
    }

    if (key_scroll >= key_count) {
        key_scroll = key_count > FK_VISIBLE_KEYS ? key_count - FK_VISIBLE_KEYS : 0;
    }

    static bool scan_logged;
    if (!scan_logged || key_count > 0) {
        printf("FidoKey: resident keys: dynamic=%u, RP records=%u, "
               "matching credentials=%u, listed=%u\n",
               (unsigned)dynamic_files, (unsigned)rp_records,
               (unsigned)credential_records, (unsigned)key_count);
        scan_logged = true;
    }
}

static void draw_key_list(void)
{
    scan_resident_keys();

    if (key_count == 0) {
        draw_center_in(4, FK_DISPLAY_WIDTH - 4, FK_LIST_TOP + 10,
                       "Нет сохранённых ключей", FK_COLOR_GREY, 1);
        return;
    }

    for (size_t row = 0; row < FK_VISIBLE_KEYS && key_scroll + row < key_count; ++row) {
        const size_t index = key_scroll + row;
        const int y = FK_LIST_TOP + (int)row * (FK_LIST_ROW_HEIGHT + FK_LIST_ROW_GAP);
        char label[40];
        strlcpy(label, key_items[index].rp_id, sizeof(label));

        /* RP IDs are normally ASCII host names, so byte and character counts match. */
        const size_t max_chars = 27;
        if (utf8_chars(label) > max_chars) {
            label[max_chars - 3] = '.';
            label[max_chars - 2] = '.';
            label[max_chars - 1] = '.';
            label[max_chars] = '\0';
        }

        draw_button(4, y, FK_DISPLAY_WIDTH - 8, FK_LIST_ROW_HEIGHT,
                    FK_COLOR_GREY, label);
    }
}


static void draw_keys_page(void)
{
    fk_display_clear(FK_COLOR_BLACK);
    fk_display_draw_rect(0, 0, FK_DISPLAY_WIDTH, FK_DISPLAY_HEIGHT, FK_COLOR_WHITE);
    draw_center_in(0, FK_DISPLAY_WIDTH, 5, "Сохранённые ключи", FK_COLOR_WHITE, 1);
    fk_display_draw_rect(0, 30, FK_DISPLAY_WIDTH, 1, FK_COLOR_WHITE);
    draw_key_list();
    draw_footer();
    fk_display_flush();
}


static void draw_settings_page(void)
{
    fk_display_clear(FK_COLOR_BLACK);
    fk_display_draw_rect(0, 0, FK_DISPLAY_WIDTH, FK_DISPLAY_HEIGHT, FK_COLOR_WHITE);
    draw_center_in(0, FK_DISPLAY_WIDTH, 3, "Настройки", FK_COLOR_WHITE, 2);
    fk_display_draw_rect(0, 30, FK_DISPLAY_WIDTH, 1, FK_COLOR_WHITE);

    draw_button(7, 44, FK_DISPLAY_WIDTH - 14, 18, FK_COLOR_GREY, "Смена пин-кода");
    draw_button(7, 70, FK_DISPLAY_WIDTH - 14, 18, FK_COLOR_DARKRED, "Сброс ключа");
    draw_footer();
    fk_display_flush();
}

static void render_current_view(void)
{
    if (view == FK_VIEW_SETTINGS) {
        draw_settings_page();
    } else {
        view = FK_VIEW_KEYS;
        draw_keys_page();
    }
}


static void show_status(fk_status_t status)
{
    if (view != FK_VIEW_STATUS && view != FK_VIEW_PIN &&
        view != FK_VIEW_DELETE_CONFIRM && view != FK_VIEW_RESET_CONFIRM) {
        return_view = view;
    }
    status_screen = status;
    status_started = board_millis();
    status_dirty = true;
    view = FK_VIEW_STATUS;
}

static void draw_circle_icon(int cx, int cy, int radius)
{
    for (int dy = -radius; dy <= radius; ++dy) {
        int dx = 0;
        while ((dx + 1) * (dx + 1) + dy * dy <= radius * radius) {
            dx++;
        }
        fk_display_fill_rect(cx - dx, cy + dy, dx * 2 + 1, 1, FK_COLOR_WHITE);
    }
}

static void draw_diamond_icon(int cx, int cy, int radius)
{
    for (int dy = -radius; dy <= radius; ++dy) {
        int width = radius - (dy < 0 ? -dy : dy);
        fk_display_fill_rect(cx - width, cy + dy, width * 2 + 1, 1, FK_COLOR_WHITE);
    }
}

static void draw_triangle_icon(int cx, int top, int height)
{
    for (int row = 0; row < height; ++row) {
        int half_width = (row * (height - 1)) / (height - 1);
        fk_display_fill_rect(cx - half_width, top + row, half_width * 2 + 1, 1, FK_COLOR_WHITE);
    }
}



static void draw_status(void)
{
    uint16_t background = FK_COLOR_CYAN;
    const char *first = "Обработка...";
    const char *second = NULL;
    const char *third = NULL;
    static char attempts[24];

    switch (status_screen) {
        case FK_STATUS_CONFIRM:
            background = FK_COLOR_PURPLE;
            first = "Подтвердите,";
            second = "что вы здесь";
            break;
        case FK_STATUS_ENTER_PIN:
            background = FK_COLOR_BLUE;
            first = "Введите пин-код";
            break;
        case FK_STATUS_PROCESSING:
            background = FK_COLOR_CYAN;
            first = "Обработка...";
            break;
        case FK_STATUS_SUCCESS:
            background = FK_COLOR_SUCCESS;
            first = "Успешно!";
            break;
        case FK_STATUS_WRONG_PIN:
            background = FK_COLOR_ORANGE;
            first = "Неверный";
            second = "пин-код";
            snprintf(attempts, sizeof(attempts), "Осталось: %u",
                     file_has_data(ef_pin) ? file_get_data(ef_pin)[0] : 0);
            third = attempts;
            break;
        case FK_STATUS_CANCELLED:
            background = FK_COLOR_ORANGE;
            first = "Аутентификация";
            second = "отменена";
            break;
        case FK_STATUS_ERROR:
            background = FK_COLOR_RED;
            first = "Ошибка";
            break;
        case FK_STATUS_BLOCKED:
            background = FK_COLOR_RED;
            first = "Превышено";
            second = "количество";
            third = "попыток";
            break;
    }

    fk_display_clear(background);

    if (status_screen == FK_STATUS_SUCCESS) {
        draw_diamond_icon(120, 82, 30);
    } else if (status_screen == FK_STATUS_WRONG_PIN ||
               status_screen == FK_STATUS_CANCELLED ||
               status_screen == FK_STATUS_ERROR ||
               status_screen == FK_STATUS_BLOCKED) {
        draw_triangle_icon(120, 48, 58);
    } else {
        draw_circle_icon(120, 82, 28);
    }

    if (!second && !third) {
        draw_center_in(4, FK_DISPLAY_WIDTH - 4, 148, first, FK_COLOR_WHITE, 1);
    } else {
        draw_center_in(4, FK_DISPLAY_WIDTH - 4, 142, first, FK_COLOR_WHITE, 1);
        draw_center_in(4, FK_DISPLAY_WIDTH - 4, 164, second, FK_COLOR_WHITE, 1);
        if (third) draw_center_in(4, FK_DISPLAY_WIDTH - 4, 186, third, FK_COLOR_WHITE, 1);
    }

    if (status_screen == FK_STATUS_CONFIRM) {
        draw_center_in(4, FK_DISPLAY_WIDTH - 4, 202,
                       "Удерживайте экран", FK_COLOR_WHITE, 1);
        draw_center_in(4, FK_DISPLAY_WIDTH - 4, 220,
                       "1 секунду", FK_COLOR_WHITE, 1);

        fk_display_draw_rect(28, 246, 184, 12, FK_COLOR_WHITE);
        int progress = 0;
        if (presence_touch_active) {
            uint32_t elapsed = board_millis() - presence_touch_started;
            if (elapsed > FK_PRESENCE_HOLD_MS) elapsed = FK_PRESENCE_HOLD_MS;
            progress = (int)((elapsed * 180U) / FK_PRESENCE_HOLD_MS);
        }
        if (progress > 0) {
            fk_display_fill_rect(30, 248, progress, 8, FK_COLOR_WHITE);
        }
    }

    /* Status pages are full-screen; navigation belongs to the home/settings pages. */
    fk_display_flush();
    status_dirty = false;
}

static void pin_input_reset(void)
{
    memset(pin_input, 0, sizeof(pin_input));
    pin_length = 0;
}


static void draw_pin_screen(void)
{
    const char *heading = "Введите текущий PIN";
    if (pin_stage == FK_PIN_STAGE_NEW) heading = "Введите новый PIN";
    else if (pin_stage == FK_PIN_STAGE_REPEAT) heading = "Повторите новый PIN";

    fk_display_clear(FK_COLOR_BLACK);
    draw_center_in(4, FK_DISPLAY_WIDTH - 4, 8, heading, FK_COLOR_WHITE, 1);

    char masked[FK_PIN_MAX + 1];
    memset(masked, '*', pin_length);
    masked[pin_length] = '\0';
    draw_center_in(0, FK_DISPLAY_WIDTH, 34, masked, FK_COLOR_WHITE, 1);

    static const char *keys[4][3] = {
        { "1", "2", "3" }, { "4", "5", "6" },
        { "7", "8", "9" }, { "<", "0", "OK" }
    };
    for (int row = 0; row < 4; ++row) {
        for (int col = 0; col < 3; ++col) {
            const int x = 18 + col * 72;
            const int y = 72 + row * 42;
            const uint16_t color = row == 3 && col == 2 ? FK_COLOR_SUCCESS : FK_COLOR_GREY;
            draw_button(x, y, 60, 34, color, keys[row][col]);
        }
    }

    draw_footer();
    fk_display_flush();
}


static void draw_confirmation(const char *title, const char *detail)
{
    fk_display_clear(FK_COLOR_BLACK);
    draw_center_in(4, FK_DISPLAY_WIDTH - 4, 58, title, FK_COLOR_WHITE, 1);
    draw_center_in(4, FK_DISPLAY_WIDTH - 4, 91, detail, FK_COLOR_GREY, 1);

    draw_button(12, 144, 100, 34, FK_COLOR_DARKRED, "Удалить");
    draw_button(128, 144, 100, 34, FK_COLOR_GREY, "Отмена");
    draw_footer();
    fk_display_flush();
}

static int verify_pin(const char *pin, uint8_t hash16_out[16])
{
    pending_old_pin_legacy = false;
    if (!file_has_data(ef_pin) || file_get_size(ef_pin) < 34) return -1;
    if (needs_power_cycle || file_get_data(ef_pin)[0] == 0) return -2;

    uint8_t digest[32] = {0}, verifier[32] = {0}, retry_data[35] = {0};
    mbedtls_sha256((const uint8_t *)pin, strlen(pin), digest, 0);
    memcpy(hash16_out, digest, 16);

    uint8_t offset = file_get_size(ef_pin) == 34 ? 2 : 3;
    if (offset == 2) double_hash_pin(hash16_out, 16, verifier);
    else pin_derive_verifier(hash16_out, 16, verifier);

    if (ct_memcmp(verifier, file_get_data(ef_pin) + offset, 32) != 0) {
        size_t size = file_get_size(ef_pin);
        if (size > sizeof(retry_data)) size = sizeof(retry_data);
        memcpy(retry_data, file_get_data(ef_pin), size);
        if (retry_data[0] > 0) retry_data[0]--;
        file_put_data(ef_pin, retry_data, (uint16_t)size);
        low_flash_available();
        new_pin_mismatches++;
        int result = (new_pin_mismatches >= 3 || retry_data[0] == 0) ? -2 : 1;
        if (result == -2) needs_power_cycle = true;
        mbedtls_platform_zeroize(digest, sizeof(digest));
        mbedtls_platform_zeroize(verifier, sizeof(verifier));
        mbedtls_platform_zeroize(retry_data, sizeof(retry_data));
        return result;
    }

    size_t size = file_get_size(ef_pin);
    if (size > sizeof(retry_data)) size = sizeof(retry_data);
    memcpy(retry_data, file_get_data(ef_pin), size);
    retry_data[0] = MAX_PIN_RETRIES;
    file_put_data(ef_pin, retry_data, (uint16_t)size);
    low_flash_available();
    new_pin_mismatches = 0;
    needs_power_cycle = false;
    pending_old_pin_legacy = (offset == 2);
    if (pending_old_pin_legacy) hash_multi(hash16_out, 16, session_pin);
    else pin_derive_session(hash16_out, 16, session_pin);

    mbedtls_platform_zeroize(digest, sizeof(digest));
    mbedtls_platform_zeroize(verifier, sizeof(verifier));
    mbedtls_platform_zeroize(retry_data, sizeof(retry_data));
    return 0;
}

static int prepare_pin_change(const uint8_t old_hash16[16])
{
    uint8_t keydev[32] = {0};
    if (pending_old_pin_legacy) hash_multi(old_hash16, 16, session_pin);
    else pin_derive_session(old_hash16, 16, session_pin);
    int result = load_keydev(keydev);
    if (result == PICOKEY_OK) result = encrypt_keydev_f1(keydev);
    mbedtls_platform_zeroize(keydev, sizeof(keydev));
    return result;
}

static int commit_pin_change(const char *pin)
{
    size_t pin_len = strlen(pin);
    if (pin_len < 4 || pin_len > FK_PIN_MAX) return -1;

    uint8_t min_pin = 4;
    file_t *min_pin_file = search_by_fid(EF_MINPINLEN, NULL, SPECIFY_EF);
    if (file_has_data(min_pin_file) && file_get_size(min_pin_file) > 0) {
        const uint8_t configured_min_pin = file_get_data(min_pin_file)[0];
        if (configured_min_pin > min_pin) {
            min_pin = configured_min_pin;
        }
    }
    if (min_pin < 4) min_pin = 4;
    if (pin_len < min_pin) return -1;

    uint8_t digest[32] = {0}, record[35] = {0};
    mbedtls_sha256((const uint8_t *)pin, pin_len, digest, 0);
    record[0] = MAX_PIN_RETRIES;
    record[1] = (uint8_t)pin_len;
    record[2] = 1;
    pin_derive_verifier(digest, 16, record + 3);

    int result = file_put_data(ef_pin, record, sizeof(record));
    if (result == PICOKEY_OK) {
        low_flash_available();
        pin_derive_session(digest, 16, session_pin);
        result = check_keydev_encrypted(session_pin);
    }
    if (result == PICOKEY_OK) {
        resetPinUvAuthToken();
        resetPersistentPinUvAuthToken();
        needs_power_cycle = false;
        new_pin_mismatches = 0;
        pending_old_pin_legacy = false;
    }

    mbedtls_platform_zeroize(digest, sizeof(digest));
    mbedtls_platform_zeroize(record, sizeof(record));
    return result;
}

static int delete_resident_credential(uint16_t credential_fid, uint16_t rp_fid)
{
    file_t *credential_file = search_dynamic_file(credential_fid);
    if (!file_has_data(credential_file)) {
        return PICOKEY_ERR_FILE_NOT_FOUND;
    }
    if (delete_file(credential_file) != PICOKEY_OK) {
        return PICOKEY_EXEC_ERROR;
    }

    file_t *rp_file = search_dynamic_file(rp_fid);
    if (file_has_data(rp_file) && file_get_size(rp_file) >= 33) {
        uint16_t size = file_get_size(rp_file);
        const uint8_t *old_data = file_get_data(rp_file);
        if (old_data[0] <= 1) {
            if (delete_file(rp_file) != PICOKEY_OK) {
                return PICOKEY_EXEC_ERROR;
            }
        } else {
            uint8_t *new_data = calloc(1, size);
            if (!new_data) {
                return PICOKEY_ERR_NO_MEMORY;
            }
            memcpy(new_data, old_data, size);
            new_data[0]--;
            int result = file_put_data(rp_file, new_data, size);
            free(new_data);
            if (result != PICOKEY_OK) {
                return result;
            }
        }
    }

    low_flash_available();
    return PICOKEY_OK;
}

static int delete_all_resident_credentials(void)
{
    int result = PICOKEY_OK;

    for (int i = 0; i < MAX_RESIDENT_CREDENTIALS; ++i) {
        file_t *credential_file = search_dynamic_file((uint16_t)(EF_CRED + i));
        if (file_has_data(credential_file) && delete_file(credential_file) != PICOKEY_OK) {
            result = PICOKEY_EXEC_ERROR;
        }
    }
    for (int i = 0; i < MAX_RESIDENT_CREDENTIALS; ++i) {
        file_t *rp_file = search_dynamic_file((uint16_t)(EF_RP + i));
        if (file_has_data(rp_file) && delete_file(rp_file) != PICOKEY_OK) {
            result = PICOKEY_EXEC_ERROR;
        }
    }
    low_flash_available();
    return result;
}

static void begin_pin_entry(fk_pin_action_t action)
{
    if (view == FK_VIEW_KEYS || view == FK_VIEW_SETTINGS) {
        return_view = view;
    }
    pin_action = action;
    pin_stage = FK_PIN_STAGE_CURRENT;
    pin_input_reset();
    view = FK_VIEW_PIN;
    draw_pin_screen();
}

static void finish_pin_action(void)
{
    uint8_t old_hash16[16] = {0};
    int result = verify_pin(pin_input, old_hash16);
    if (result != 0) {
        show_status(result == -2 ? FK_STATUS_BLOCKED : FK_STATUS_WRONG_PIN);
        pin_input_reset();
        mbedtls_platform_zeroize(old_hash16, sizeof(old_hash16));
        return;
    }

    if (pin_action == FK_PIN_ACTION_CHANGE) {
        result = prepare_pin_change(old_hash16);
        if (result != PICOKEY_OK) {
            show_status(FK_STATUS_ERROR);
            pin_input_reset();
        } else {
            memcpy(pending_old_pin_hash, old_hash16, sizeof(pending_old_pin_hash));
            pin_stage = FK_PIN_STAGE_NEW;
            pin_input_reset();
            draw_pin_screen();
        }
        mbedtls_platform_zeroize(old_hash16, sizeof(old_hash16));
        return;
    }

    if (pin_action == FK_PIN_ACTION_DELETE) {
        result = delete_resident_credential(selected_fid, selected_rp_fid);
    } else {
        result = delete_all_resident_credentials();
    }

    mbedtls_platform_zeroize(old_hash16, sizeof(old_hash16));
    scan_resident_keys();
    show_status(result == PICOKEY_OK ? FK_STATUS_SUCCESS : FK_STATUS_ERROR);
}

static void accept_pin_step(void)
{
    if (pin_length == 0) return;
    pin_input[pin_length] = '\0';

    if (pin_stage == FK_PIN_STAGE_CURRENT) {
        finish_pin_action();
        return;
    }

    if (pin_stage == FK_PIN_STAGE_NEW) {
        if (pin_length < 4 || pin_length > FK_PIN_MAX) {
            show_status(FK_STATUS_ERROR);
            pin_input_reset();
            return;
        }
        strlcpy(new_pin, pin_input, sizeof(new_pin));
        pin_stage = FK_PIN_STAGE_REPEAT;
        pin_input_reset();
        draw_pin_screen();
        return;
    }

    if (strcmp(new_pin, pin_input) != 0) {
        show_status(FK_STATUS_ERROR);
        pin_stage = FK_PIN_STAGE_NEW;
        pin_input_reset();
        mbedtls_platform_zeroize(new_pin, sizeof(new_pin));
        return;
    }

    int result = commit_pin_change(new_pin);
    mbedtls_platform_zeroize(new_pin, sizeof(new_pin));
    mbedtls_platform_zeroize(pending_old_pin_hash, sizeof(pending_old_pin_hash));
    pin_input_reset();
    show_status(result == PICOKEY_OK ? FK_STATUS_SUCCESS : FK_STATUS_ERROR);
}


static void handle_pin_touch(int x, int y)
{
    if (y < 72 || y >= 72 + 4 * 42) return;

    const int row = (y - 72) / 42;
    const int column = (x - 18) / 72;
    if (column < 0 || column > 2 || row < 0 || row > 3) return;

    if (row == 3 && column == 2) {
        accept_pin_step();
        return;
    }
    if (row == 3 && column == 0) {
        if (pin_length > 0) pin_input[--pin_length] = '\0';
        draw_pin_screen();
        return;
    }

    const char digit = (row == 3 && column == 1) ? '0' :
                       (char)('1' + row * 3 + column);
    if (pin_length < FK_PIN_MAX) {
        pin_input[pin_length++] = digit;
        pin_input[pin_length] = '\0';
        draw_pin_screen();
    }
}


static void handle_touch(int x, int y)
{
    /* Navigation remains available even while an authenticator request is active. */
    if ((view == FK_VIEW_KEYS || view == FK_VIEW_SETTINGS) &&
        y >= FK_FOOTER_TOP) {
        if (x < FK_DISPLAY_WIDTH / 2) {
            view = FK_VIEW_SETTINGS;
            draw_settings_page();
        } else {
            view = FK_VIEW_KEYS;
            key_scroll = 0;
            draw_keys_page();
        }
        return;
    }

    if (is_busy() || workflow_active) return;

    if (view == FK_VIEW_PIN) {
        handle_pin_touch(x, y);
        return;
    }

    if (view == FK_VIEW_STATUS) {
        if (status_screen != FK_STATUS_CONFIRM &&
            status_screen != FK_STATUS_PROCESSING &&
            status_screen != FK_STATUS_ENTER_PIN) {
            view = return_view;
            render_current_view();
        }
        return;
    }

    if (view == FK_VIEW_DELETE_CONFIRM || view == FK_VIEW_RESET_CONFIRM) {
        if (y >= 140 && y <= 180) {
            if (x < FK_DISPLAY_WIDTH / 2) {
                begin_pin_entry(view == FK_VIEW_DELETE_CONFIRM ?
                                FK_PIN_ACTION_DELETE : FK_PIN_ACTION_RESET);
            } else {
                view = return_view;
                render_current_view();
            }
        }
        return;
    }

    if (view == FK_VIEW_SETTINGS) {
        if (y >= 44 && y < 62) {
            begin_pin_entry(FK_PIN_ACTION_CHANGE);
        } else if (y >= 70 && y < 88) {
            return_view = FK_VIEW_SETTINGS;
            view = FK_VIEW_RESET_CONFIRM;
            draw_confirmation("Сброс ключа", "Удалить все сохранённые ключи?");
        }
        return;
    }

    if (view == FK_VIEW_KEYS) {
        const int relative_y = y - FK_LIST_TOP;
        if (relative_y < 0) return;

        const int row_step = FK_LIST_ROW_HEIGHT + FK_LIST_ROW_GAP;
        const int row = relative_y / row_step;
        if (row < 0 || row >= FK_VISIBLE_KEYS ||
            relative_y % row_step >= FK_LIST_ROW_HEIGHT ||
            x < 4 || x >= FK_DISPLAY_WIDTH - 4) {
            return;
        }

        scan_resident_keys();
        const size_t index = key_scroll + (size_t)row;
        if (index >= key_count) return;

        selected_fid = key_items[index].credential_fid;
        selected_rp_fid = key_items[index].rp_fid;
        return_view = FK_VIEW_KEYS;

        char title[40];
        strlcpy(title, key_items[index].rp_id, sizeof(title));
        if (utf8_chars(title) > 27) {
            title[24] = '.';
            title[25] = '.';
            title[26] = '.';
            title[27] = '\0';
        }

        view = FK_VIEW_DELETE_CONFIRM;
        draw_confirmation("Удалить ключ?", title);
    }
}

static void handle_vertical_swipe(int start_y, int end_y)
{
    if (view != FK_VIEW_KEYS || abs(end_y - start_y) < 20) return;

    scan_resident_keys();
    const int rows = MAX(1, abs(end_y - start_y) /
                         (FK_LIST_ROW_HEIGHT + FK_LIST_ROW_GAP));
    const size_t max_scroll = key_count > FK_VISIBLE_KEYS ?
                              key_count - FK_VISIBLE_KEYS : 0;

    if (end_y < start_y) {
        key_scroll += (size_t)rows;
        if (key_scroll > max_scroll) key_scroll = max_scroll;
    } else {
        key_scroll = key_scroll > (size_t)rows ?
                     key_scroll - (size_t)rows : 0;
    }

    draw_keys_page();
}



static bool cbor_read_head(const uint8_t *data, size_t length, size_t *offset,
                           uint8_t *major_type, uint64_t *value)
{
    if (*offset >= length) return false;

    const uint8_t initial = data[(*offset)++];
    const uint8_t additional = initial & 0x1F;
    *major_type = initial >> 5;

    if (additional < 24) {
        *value = additional;
        return true;
    }

    size_t bytes = 0;
    if (additional == 24) bytes = 1;
    else if (additional == 25) bytes = 2;
    else if (additional == 26) bytes = 4;
    else if (additional == 27) bytes = 8;
    else return false;

    if (bytes > length - *offset) return false;

    uint64_t result = 0;
    for (size_t i = 0; i < bytes; ++i) {
        result = (result << 8) | data[(*offset)++];
    }
    *value = result;
    return true;
}

static bool cbor_skip_value(const uint8_t *data, size_t length, size_t *offset, unsigned depth)
{
    if (depth > 8) return false;

    uint8_t major = 0;
    uint64_t value = 0;
    if (!cbor_read_head(data, length, offset, &major, &value)) return false;

    if (major == 0 || major == 1 || major == 7) return true;

    if (major == 2 || major == 3) {
        if (value > length - *offset) return false;
        *offset += (size_t)value;
        return true;
    }

    if (major == 4) {
        if (value > length) return false;
        for (uint64_t i = 0; i < value; ++i) {
            if (!cbor_skip_value(data, length, offset, depth + 1)) return false;
        }
        return true;
    }

    if (major == 5) {
        if (value > length / 2) return false;
        for (uint64_t i = 0; i < value * 2; ++i) {
            if (!cbor_skip_value(data, length, offset, depth + 1)) return false;
        }
        return true;
    }

    if (major == 6) {
        return cbor_skip_value(data, length, offset, depth + 1);
    }

    return false;
}

static bool get_client_pin_fields(const uint8_t *data, size_t length,
                                    uint8_t *subcommand, uint8_t *permissions)
{
    *subcommand = 0xFF;
    *permissions = 0;

    if (data == NULL || length < 2 || data[0] != CTAP_CLIENT_PIN) {
        return false;
    }

    const uint8_t *payload = data + 1;
    const size_t payload_length = length - 1;
    size_t offset = 0;
    uint8_t major = 0;
    uint64_t pairs = 0;

    if (!cbor_read_head(payload, payload_length, &offset, &major, &pairs) ||
        major != 5 || pairs > payload_length) {
        return false;
    }

    bool found_subcommand = false;
    for (uint64_t i = 0; i < pairs; ++i) {
        uint8_t key_major = 0;
        uint64_t key = 0;
        if (!cbor_read_head(payload, payload_length, &offset, &key_major, &key) ||
            key_major != 0) {
            return false;
        }

        if (key == 0x02 || key == 0x09) {
            uint8_t value_major = 0;
            uint64_t value = 0;
            if (!cbor_read_head(payload, payload_length, &offset,
                                &value_major, &value) || value_major != 0 ||
                value > UINT8_MAX) {
                return false;
            }

            if (key == 0x02) {
                *subcommand = (uint8_t)value;
                found_subcommand = true;
            } else {
                *permissions = (uint8_t)value;
            }
        } else if (!cbor_skip_value(payload, payload_length, &offset, 0)) {
            return false;
        }
    }

    return found_subcommand;
}

static void fk_ctap_event_push_locked(uint8_t type, uint8_t command,
                                      uint8_t subcommand, uint8_t permissions,
                                      uint8_t status)
{
    const uint8_t next = (uint8_t)((fk_ctap_event_head + 1) %
                                   FK_CTAP_EVENT_CAPACITY);
    if (next == fk_ctap_event_tail) {
        /* Retain the newest event if the UI task was briefly starved. */
        fk_ctap_event_tail = (uint8_t)((fk_ctap_event_tail + 1) %
                                       FK_CTAP_EVENT_CAPACITY);
    }

    fk_ctap_events[fk_ctap_event_head] = (fk_ctap_event_t) {
        .type = type,
        .command = command,
        .subcommand = subcommand,
        .permissions = permissions,
        .status = status
    };
    fk_ctap_event_head = next;
}

static bool fk_ctap_event_pop(fk_ctap_event_t *event)
{
    bool available = false;

    portENTER_CRITICAL(&fk_ctap_event_mux);
    if (fk_ctap_event_tail != fk_ctap_event_head) {
        *event = fk_ctap_events[fk_ctap_event_tail];
        fk_ctap_event_tail = (uint8_t)((fk_ctap_event_tail + 1) %
                                       FK_CTAP_EVENT_CAPACITY);
        available = true;
    }
    portEXIT_CRITICAL(&fk_ctap_event_mux);

    return available;
}

/*
 * These callbacks are invoked by the CTAP worker itself, so short requests
 * cannot disappear between UI polling intervals.
 */
void fidokey_ctap_request_started(uint8_t command,
                                 const uint8_t *data, size_t length)
{
    uint8_t subcommand = 0xFF;
    uint8_t permissions = 0;

    if (command == CTAP_CLIENT_PIN) {
        get_client_pin_fields(data, length, &subcommand, &permissions);
    }

    printf("FidoKey: CTAP START cmd=%02X sub=%02X permissions=%02X\n",
           command, subcommand, permissions);

    portENTER_CRITICAL(&fk_ctap_event_mux);
    host_cancel_requested = false;
    ctap_request_in_progress = true;
    current_ctap_command = command;
    current_ctap_subcommand = subcommand;
    current_ctap_permissions = permissions;
    fk_ctap_event_push_locked(FK_CTAP_EVENT_START, command,
                              subcommand, permissions, 0);
    portEXIT_CRITICAL(&fk_ctap_event_mux);
}

void fidokey_ctap_request_finished(uint8_t command,
                                  const uint8_t *data, size_t length,
                                  uint8_t status)
{
    (void)data;
    (void)length;

    portENTER_CRITICAL(&fk_ctap_event_mux);

    /*
     * Do not parse the receive buffer again here. It may already contain
     * CTAPHID_CANCEL; use the immutable request metadata captured at START.
     */
    const uint8_t completed_command = ctap_request_in_progress ?
                                      current_ctap_command : command;
    const uint8_t completed_subcommand = ctap_request_in_progress ?
                                         current_ctap_subcommand : 0xFF;
    const uint8_t completed_permissions = ctap_request_in_progress ?
                                          current_ctap_permissions : 0;

    ctap_request_in_progress = false;
    current_ctap_command = 0;
    current_ctap_subcommand = 0xFF;
    current_ctap_permissions = 0;
    fk_ctap_event_push_locked(FK_CTAP_EVENT_FINISH, completed_command,
                              completed_subcommand, completed_permissions, status);
    portEXIT_CRITICAL(&fk_ctap_event_mux);

    printf("FidoKey: CTAP FINISH cmd=%02X sub=%02X permissions=%02X status=%02X\n",
           completed_command, completed_subcommand, completed_permissions, status);
}

/* Called directly by the USB HID parser when CTAPHID_CANCEL is received. */
void fidokey_ctaphid_cancel_received(void)
{
    bool active_request = false;

    portENTER_CRITICAL(&fk_ctap_event_mux);

    /*
     * CTAPHID_CANCEL may arrive just after the worker has completed the CBOR
     * request but before the host has finished its transport cleanup. Such a
     * late CANCEL must not be interpreted as cancellation of the next UI
     * authentication workflow.
     */
    if (ctap_request_in_progress) {
        active_request = true;
        host_cancel_requested = true;
        fk_ctap_event_push_locked(FK_CTAP_EVENT_CANCEL,
                                  current_ctap_command,
                                  current_ctap_subcommand,
                                  current_ctap_permissions, 0);
    }

    portEXIT_CRITICAL(&fk_ctap_event_mux);

    if (active_request) {
        /* Wake a worker that is currently waiting for touch confirmation. */
        fidokey_presence_cancel();
    } else {
        printf("FidoKey: ignoring CTAPHID_CANCEL without active CTAP request\n");
    }
}

bool fidokey_ctap_cancel_requested(void)
{
    bool cancelled;

    portENTER_CRITICAL(&fk_ctap_event_mux);
    cancelled = host_cancel_requested;
    portEXIT_CRITICAL(&fk_ctap_event_mux);

    return cancelled;
}

static void show_live_status(fk_status_t status)
{
    if (status != FK_STATUS_CONFIRM &&
        (view == FK_VIEW_PIN || view == FK_VIEW_DELETE_CONFIRM ||
         view == FK_VIEW_RESET_CONFIRM)) {
        return;
    }

    if (view != FK_VIEW_STATUS || status_screen != status) {
        if (view != FK_VIEW_STATUS) return_view = view;
        status_screen = status;
        status_started = board_millis();
        status_dirty = true;
        view = FK_VIEW_STATUS;
    }
}


static void defer_terminal_status(fk_status_t status)
{
    workflow_active = true;
    terminal_status_pending = true;
    pending_terminal_status = status;
    pin_token_ready = false;
    workflow_last_activity = board_millis();
    show_live_status(FK_STATUS_PROCESSING);
}

static void show_wrong_pin_notice(void)
{
    const uint32_t now = board_millis();
    workflow_active = true;
    terminal_status_pending = false;
    wrong_pin_notice_pending = true;
    pin_token_ready = false;
    wrong_pin_notice_started = now;
    workflow_last_activity = now;
    show_live_status(FK_STATUS_WRONG_PIN);
}

static bool fk_is_user_operation(uint8_t command)
{
    /*
     * GetNextAssertion is only a continuation of GetAssertion. It must not
     * start or complete a separate UI authentication workflow.
     */
    return command == CTAP_MAKE_CREDENTIAL ||
           command == CTAP_GET_ASSERTION;
}

static bool fk_is_reset_operation(uint8_t command)
{
    return command == CTAP_RESET;
}

static bool fk_is_authentication_pin_token(const fk_ctap_event_t *event)
{
    if (event->command != CTAP_CLIENT_PIN) {
        return false;
    }

    /* CTAP 2.0 getPINToken grants MC+GA by definition. */
    if (event->subcommand == 0x05) {
        return true;
    }

    /*
     * A CTAP 2.1 permissioned token belongs to authentication only when it
     * explicitly grants MakeCredential or GetAssertion permission. Tokens
     * limited to credential management must not affect the auth display.
     */
    return event->subcommand == 0x09 &&
           (event->permissions & (CTAP_PERMISSION_MC | CTAP_PERMISSION_GA)) != 0;
}

static bool fk_is_pin_token_request(const fk_ctap_event_t *event)
{
    return fk_is_authentication_pin_token(event);
}

static bool fk_is_pin_change_request(const fk_ctap_event_t *event)
{
    return event->command == CTAP_CLIENT_PIN &&
           (event->subcommand == 0x03 || event->subcommand == 0x04);
}

static void begin_authentication_workflow(bool show_processing)
{
    cancel_latched = false;
    presence_prompt_active = false;
    presence_touch_active = false;
    presence_touch_ignore_until_release = false;
    presence_confirmed = false;
    workflow_active = true;
    pin_challenge_active = false;
    pin_token_ready = false;
    pin_management_workflow = false;
    terminal_status_pending = false;
    wrong_pin_notice_pending = false;
    workflow_last_activity = board_millis();
    if (show_processing) {
        show_live_status(FK_STATUS_PROCESSING);
    }
}

static void finish_authentication_request(const fk_ctap_event_t *event)
{
    const uint8_t result = event->status;

    printf("FidoKey: CTAP done cmd=%02X sub=%02X permissions=%02X status=%02X\n",
           event->command, event->subcommand, event->permissions, result);

    if (cancel_latched) {
        return;
    }

    /* An empty GetAssertion lookup is a normal result, not a UI failure. */
    if (event->command == CTAP_GET_ASSERTION &&
        result == CTAP2_ERR_NO_CREDENTIALS &&
        !pin_challenge_active &&
        !pin_token_ready &&
        !pin_management_workflow &&
        !wrong_pin_notice_pending) {
        workflow_active = false;
        pin_challenge_active = false;
        pin_token_ready = false;
        pin_management_workflow = false;
        terminal_status_pending = false;
        workflow_last_activity = board_millis();
        if (view == FK_VIEW_STATUS && status_screen == FK_STATUS_PROCESSING) {
            view = return_view;
            render_current_view();
        }
        printf("FidoKey: ignoring GetAssertion NO_CREDENTIALS UI transition\n");
        return;
    }

    if (result == CTAP2_ERR_KEEPALIVE_CANCEL ||
        result == CTAP2_ERR_USER_ACTION_TIMEOUT ||
        result == CTAP2_ERR_OPERATION_DENIED) {
        workflow_active = false;
        pin_challenge_active = false;
        pin_token_ready = false;
        pin_management_workflow = false;
        terminal_status_pending = false;
        wrong_pin_notice_pending = false;
        show_status(FK_STATUS_CANCELLED);
        return;
    }

    if (needs_power_cycle ||
        result == CTAP2_ERR_PIN_BLOCKED ||
        result == CTAP2_ERR_PIN_AUTH_BLOCKED) {
        workflow_active = false;
        pin_challenge_active = false;
        pin_token_ready = false;
        pin_management_workflow = false;
        terminal_status_pending = false;
        wrong_pin_notice_pending = false;
        show_status(FK_STATUS_BLOCKED);
        return;
    }

    if (fk_is_pin_token_request(event)) {
        if (!workflow_active || !pin_challenge_active) {
            return;
        }

        if (result == CTAP2_ERR_PIN_INVALID) {
            show_wrong_pin_notice();
        } else if (result == CTAP2_OK) {
            /*
             * Keep the authentication workflow alive until the following
             * MakeCredential/GetAssertion response is received. Windows may
             * issue management-only ClientPIN requests in between; those
             * requests must not close or restart this screen.
             */
            pin_challenge_active = false;
            pin_token_ready = true;
            terminal_status_pending = false;
            wrong_pin_notice_pending = false;
            workflow_last_activity = board_millis();
            show_live_status(FK_STATUS_PROCESSING);
        } else {
            pin_token_ready = false;
            defer_terminal_status(FK_STATUS_ERROR);
        }
        return;
    }

    if (fk_is_pin_change_request(event)) {
        if (!pin_management_workflow || !workflow_active || !pin_challenge_active) {
            return;
        }

        if (result == CTAP2_ERR_PIN_INVALID) {
            show_wrong_pin_notice();
        } else if (result == CTAP2_OK) {
            /* PIN setup/change is complete, but is not a login success. */
            workflow_active = false;
            pin_challenge_active = false;
            pin_token_ready = false;
            pin_management_workflow = false;
            terminal_status_pending = false;
            wrong_pin_notice_pending = false;
            cancel_latched = false;
            if (view == FK_VIEW_STATUS) {
                view = return_view;
                render_current_view();
            }
        } else {
            defer_terminal_status(FK_STATUS_ERROR);
        }
        return;
    }

    if (fk_is_reset_operation(event->command)) {
        defer_terminal_status(result == CTAP2_OK ?
                              FK_STATUS_SUCCESS : FK_STATUS_ERROR);
        return;
    }

    if (fk_is_user_operation(event->command)) {
        /* This response consumes the token, whether it succeeds or is rejected. */
        pin_token_ready = false;

        if (result == CTAP2_ERR_PUAT_REQUIRED ||
            result == CTAP2_ERR_PIN_NOT_SET ||
            result == CTAP2_ERR_PIN_AUTH_INVALID) {
            /* Only a real MC/GA request can request the authentication PIN UI. */
            workflow_active = true;
            pin_challenge_active = true;
            terminal_status_pending = false;
            workflow_last_activity = board_millis();
            /*
             * Windows may retry GetAssertion immediately after a rejected PIN.
             * Keep the wrong-PIN notice visible for its full display interval;
             * poll_fido_status() will return to ENTER_PIN when it expires.
             */
            if (!wrong_pin_notice_pending) {
                show_live_status(FK_STATUS_ENTER_PIN);
            }
        } else if (result == CTAP2_ERR_PIN_INVALID) {
            pin_challenge_active = true;
            show_wrong_pin_notice();
        } else if (result == CTAP2_OK) {
            pin_challenge_active = false;
            defer_terminal_status(FK_STATUS_SUCCESS);
        } else if (result == CTAP2_ERR_OPERATION_PENDING ||
                   result == CTAP2_ERR_USER_ACTION_PENDING) {
            workflow_active = true;
            terminal_status_pending = false;
            wrong_pin_notice_pending = false;
            workflow_last_activity = board_millis();
            show_live_status(FK_STATUS_PROCESSING);
        } else {
            defer_terminal_status(FK_STATUS_ERROR);
        }
        return;
    }

    /* getKeyAgreement, CredentialManagement, PIN setup/change and config
       commands deliberately do not create authentication status transitions. */
    if (event->command == CTAP_CLIENT_PIN &&
        event->subcommand == 0x02 &&
        workflow_active &&
        pin_challenge_active &&
        result != CTAP2_OK) {
        defer_terminal_status(FK_STATUS_ERROR);
    }
}

static void process_ctap_event(const fk_ctap_event_t *event)
{
    if (event->type == FK_CTAP_EVENT_CANCEL) {
        const bool cancelled_management_request =
            event->command == CTAP_CREDENTIAL_MGMT ||
            (event->command == CTAP_CLIENT_PIN &&
             ((event->subcommand == 0x03 || event->subcommand == 0x04) ||
              (event->subcommand == 0x09 &&
               (event->permissions & (CTAP_PERMISSION_MC | CTAP_PERMISSION_GA)) == 0)));

        /*
         * A standalone ClientPIN / credential-management operation is not
         * an authentication workflow and must not produce an auth-cancelled
         * screen. The START event is queued before CANCEL for an active flow.
         */
        if (cancelled_management_request) {
            /*
             * A management cancellation only closes a PIN-change workflow
             * that this UI itself started. It must not dismiss an unrelated
             * active WebAuthn authentication or its PIN prompt.
             */
            if (pin_management_workflow) {
                cancel_latched = false;
                workflow_active = false;
                pin_challenge_active = false;
                pin_token_ready = false;
                pin_management_workflow = false;
                terminal_status_pending = false;
                wrong_pin_notice_pending = false;
                if (view == FK_VIEW_STATUS) {
                    view = return_view;
                    render_current_view();
                }
            }
            return;
        }

        if (workflow_active) {
            printf("FidoKey: CTAPHID_CANCEL received during authentication\n");
            cancel_latched = true;
            workflow_active = false;
            pin_challenge_active = false;
            terminal_status_pending = false;
            wrong_pin_notice_pending = false;
            show_status(FK_STATUS_CANCELLED);
        }
        return;
    }

    const bool user_operation = fk_is_user_operation(event->command);
    const bool pin_token_request = fk_is_pin_token_request(event);
    const bool key_agreement =
        event->command == CTAP_CLIENT_PIN && event->subcommand == 0x02;

    /*
     * GetNextAssertion is part of the preceding GetAssertion transaction.
     * Keep its pending result open until the continuation has completed.
     */
    if (event->type == FK_CTAP_EVENT_START &&
        event->command == CTAP_GET_NEXT_ASSERTION &&
        workflow_active && terminal_status_pending) {
        workflow_last_activity = board_millis();
        return;
    }

    if (event->type == FK_CTAP_EVENT_FINISH &&
        event->command == CTAP_GET_NEXT_ASSERTION &&
        workflow_active && terminal_status_pending) {
        workflow_last_activity = board_millis();
        if (event->status != CTAP2_OK) {
            defer_terminal_status(FK_STATUS_ERROR);
        }
        return;
    }

    if (event->type == FK_CTAP_EVENT_START) {
        if (user_operation) {
            /*
             * Windows may retry GetAssertion while preparing or retrying the
             * PIN dialog. Keep a wrong-PIN notice visible for its full duration.
             */
            if (workflow_active &&
                (pin_challenge_active || pin_token_ready)) {
                terminal_status_pending = false;
                workflow_last_activity = board_millis();
                if (!wrong_pin_notice_pending) {
                    show_live_status(pin_challenge_active ?
                                     FK_STATUS_ENTER_PIN : FK_STATUS_PROCESSING);
                }
            } else {
                begin_authentication_workflow(event->command != CTAP_GET_ASSERTION);
            }
        } else if (fk_is_reset_operation(event->command)) {
            begin_authentication_workflow(true);
        } else if (key_agreement && workflow_active &&
                   pin_challenge_active) {
            /*
             * A standalone getKeyAgreement can be part of Windows key
             * management. Only keep showing the PIN prompt when an earlier
             * MC/GA request explicitly established the PIN challenge.
             */
            terminal_status_pending = false;
            workflow_last_activity = board_millis();
            if (!wrong_pin_notice_pending) {
                show_live_status(FK_STATUS_ENTER_PIN);
            }
        } else if (fk_is_pin_change_request(event)) {
            /*
             * Windows PIN setup/change requests follow the same ClientPIN
             * key-agreement exchange, but their final result is not a login.
             * They own a separate workflow and must not replace an active
             * WebAuthn authentication.
             */
            if (!workflow_active) {
                begin_authentication_workflow(true);
                pin_management_workflow = true;
            }

            if (pin_management_workflow) {
                pin_challenge_active = true;
                terminal_status_pending = false;
                workflow_last_activity = board_millis();
                if (!wrong_pin_notice_pending) {
                    show_live_status(FK_STATUS_ENTER_PIN);
                }
            }
        } else if (pin_token_request) {
            /*
             * Also accept hosts that begin directly with an authentication
             * PIN-token request rather than first sending PUAT_REQUIRED.
             */
            if (!workflow_active) {
                begin_authentication_workflow(true);
            }
            pin_challenge_active = true;
            terminal_status_pending = false;
            workflow_last_activity = board_millis();
            if (!wrong_pin_notice_pending) {
                show_live_status(FK_STATUS_ENTER_PIN);
            }
        }
        return;
    }

    if (event->type == FK_CTAP_EVENT_FINISH &&
        (user_operation ||
         fk_is_reset_operation(event->command) ||
         ((pin_token_request || fk_is_pin_change_request(event)) &&
          workflow_active && pin_challenge_active) ||
         (key_agreement && workflow_active && pin_challenge_active &&
          event->status != CTAP2_OK))) {
        finish_authentication_request(event);
    }

}


static bool handle_presence_touch(bool down)
{
    const uint32_t now = board_millis();
    const bool pending = fidokey_presence_is_pending();

    if (pending && !presence_confirmed) {
        if (!presence_prompt_active) {
            presence_prompt_active = true;
            presence_touch_active = false;
            /* A finger already on the glass cannot approve a new request. */
            presence_touch_ignore_until_release = down;
            presence_last_redraw = 0;
            show_live_status(FK_STATUS_CONFIRM);
            status_dirty = true;
        }

        if (presence_touch_ignore_until_release) {
            if (!down) {
                presence_touch_ignore_until_release = false;
                status_dirty = true;
            }
        } else {
            if (down && !presence_touch_active) {
                presence_touch_active = true;
                presence_touch_started = now;
                presence_last_redraw = now;
                status_dirty = true;
            }

            /*
             * Check the hold duration even on the release sample. Otherwise a
             * release just after the one-second mark could miss the last poll.
             */
            if (presence_touch_active &&
                now - presence_touch_started >= FK_PRESENCE_HOLD_MS) {
                presence_confirmed = true;
                presence_prompt_active = false;
                presence_touch_active = false;
                presence_touch_ignore_until_release = down;
                fidokey_presence_confirm();
                show_live_status(FK_STATUS_PROCESSING);
            } else if (presence_touch_active && !down) {
                /* Releasing early resets the one-second confirmation. */
                presence_touch_active = false;
                status_dirty = true;
            } else if (presence_touch_active &&
                       now - presence_last_redraw >= FK_PRESENCE_REDRAW_MS) {
                presence_last_redraw = now;
                status_dirty = true;
            }
        }

        return true;
    }

    if (presence_prompt_active) {
        /* Consume the release that ended/cancelled the prompt; do not click UI. */
        presence_prompt_active = false;
        presence_touch_active = false;
        presence_touch_ignore_until_release = down;
        if (view == FK_VIEW_STATUS && status_screen == FK_STATUS_CONFIRM) {
            status_dirty = true;
        }
        return true;
    }

    if (presence_confirmed && !pending) {
        presence_confirmed = false;
    }

    if (presence_touch_ignore_until_release) {
        if (!down) {
            presence_touch_ignore_until_release = false;
        }
        return true;
    }

    return false;
}

static void poll_fido_status(void)
{
    const uint32_t now = board_millis();
    fk_ctap_event_t event;

    while (fk_ctap_event_pop(&event)) {
        process_ctap_event(&event);
    }

    if (workflow_active) {
        if (fidokey_presence_is_pending() && !presence_confirmed) {
            show_live_status(FK_STATUS_CONFIRM);
        } else if (status_screen == FK_STATUS_CONFIRM) {
            show_live_status(FK_STATUS_PROCESSING);
        }

        if (wrong_pin_notice_pending &&
            now - wrong_pin_notice_started >= FK_WRONG_PIN_NOTICE_MS) {
            wrong_pin_notice_pending = false;
            show_live_status(pin_challenge_active ?
                             FK_STATUS_ENTER_PIN : FK_STATUS_PROCESSING);
        }

        if (terminal_status_pending &&
            now - workflow_last_activity >= FK_WORKFLOW_SETTLE_MS) {
            const fk_status_t final_status = pending_terminal_status;
            terminal_status_pending = false;
            workflow_active = false;
            pin_challenge_active = false;
            pin_token_ready = false;
            pin_management_workflow = false;
            wrong_pin_notice_pending = false;
            show_status(final_status);
            return;
        }

        if (now - workflow_last_activity > 90000) {
            /* The browser abandoned the operation without sending CANCEL. */
            terminal_status_pending = false;
            workflow_active = false;
            pin_challenge_active = false;
            pin_token_ready = false;
            pin_management_workflow = false;
            wrong_pin_notice_pending = false;
            view = return_view;
            render_current_view();
        }
        return;
    }

    if (view == FK_VIEW_STATUS &&
        status_screen != FK_STATUS_CONFIRM &&
        status_screen != FK_STATUS_PROCESSING &&
        status_screen != FK_STATUS_ENTER_PIN &&
        now - status_started > FK_STATUS_MS) {
        view = return_view;
        cancel_latched = false;
        render_current_view();
    }
}

static void fidokey_ui_task(void *arg)
{
    (void)arg;

    if (!startup_display_ready) {
        vTaskDelete(NULL);
        return;
    }

    scan_resident_keys();

    /* Start with an empty UI-side authentication state. */
    cancel_latched = false;
    workflow_active = false;
    pin_challenge_active = false;
    pin_token_ready = false;
    pin_management_workflow = false;
    terminal_status_pending = false;
    wrong_pin_notice_pending = false;

    view = FK_VIEW_KEYS;
    draw_keys_page();

    for (;;) {
        int x = 0;
        int y = 0;
        const bool down = fk_touch_get_point(&x, &y);

        /* Poll CTAP first so a newly requested presence prompt owns the touch. */
        poll_fido_status();

        if (handle_presence_touch(down)) {
            touch_was_down = down;
            if (view == FK_VIEW_STATUS && status_dirty) {
                draw_status();
            }
            vTaskDelay(pdMS_TO_TICKS(10));
            continue;
        }

        if (down) {
            if (!touch_was_down) {
                last_touch_ms = board_millis();
                touch_start_x = x;
                touch_start_y = y;
                printf("FidoKey touch: x=%d y=%d\n", x, y);
            }
            touch_last_x = x;
            touch_last_y = y;
        } else if (touch_was_down) {
            if (view == FK_VIEW_KEYS &&
                abs(touch_last_y - touch_start_y) >= 20) {
                handle_vertical_swipe(touch_start_y, touch_last_y);
            } else {
                handle_touch(touch_start_x, touch_start_y);
            }
        }

        touch_was_down = down;
        if (view == FK_VIEW_STATUS && status_dirty) {
            draw_status();
        }

        vTaskDelay(pdMS_TO_TICKS(10));
    }
}


static void draw_startup_screen(void)
{
    fk_display_clear(FK_COLOR_BLACK);
    fk_display_draw_rect(0, 0, FK_DISPLAY_WIDTH, FK_DISPLAY_HEIGHT, FK_COLOR_WHITE);
    draw_center_in(4, FK_DISPLAY_WIDTH - 4, 115,
                   "Запуск FidoKey", FK_COLOR_WHITE, 1);
    draw_center_in(4, FK_DISPLAY_WIDTH - 4, 144,
                   "Инициализация ключа...", FK_COLOR_GREY, 1);
    fk_display_flush();
}

static void fidokey_startup_task(void *arg)
{
    TaskHandle_t caller = (TaskHandle_t)arg;

    /*
     * Keep LovyanGFX and FIDO initialization off app_main's small stack.
     * This task finishes before app_main allows the USB service loop to run.
     */
    printf("FidoKey: initializing display\n");
    startup_display_ready = fk_display_init();
    if (startup_display_ready) {
        draw_startup_screen();
        printf("FidoKey: display initialized\n");
    } else {
        printf("FidoKey: display initialization failed\n");
    }

    printf("FidoKey: initializing authenticator storage\n");
    init_fido();
    printf("FidoKey: authenticator storage initialized\n");

    xTaskNotifyGive(caller);
    vTaskDelete(NULL);
}

int picokey_init(void)
{
    if (!fidokey_presence_init()) {
        printf("FidoKey: failed to initialize touch-presence service\n");
        return -1;
    }

    /*
     * TinyUSB is installed, but the SDK has not started its USB processing
     * loop yet. Wait for a dedicated, large-stack initializer so the first
     * USB request cannot race FIDO storage initialization.
     */
    TaskHandle_t caller = xTaskGetCurrentTaskHandle();
    BaseType_t result = xTaskCreatePinnedToCore(
        fidokey_startup_task, "fidokey_startup", 12288,
        (void *)caller, 2, NULL, ESP32_CORE0);
    if (result != pdPASS) {
        printf("FidoKey: failed to create startup task\n");
        return -1;
    }

    ulTaskNotifyTake(pdTRUE, portMAX_DELAY);

    if (!startup_display_ready) {
        return 0;
    }

    result = xTaskCreatePinnedToCore(
        fidokey_ui_task, "fidokey_ui", 8192, NULL, 1, NULL, ESP32_CORE0);
    if (result != pdPASS) {
        printf("FidoKey: failed to create UI task\n");
        return -1;
    }

    return 0;
}


