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
extern uint8_t cbor_cmd;
extern const uint8_t *cbor_data;
extern size_t cbor_len;
/* Shared with the USB task; force fresh reads across ESP32 cores. */
extern volatile bool cancel_button;
extern volatile uint8_t last_cmd;

extern int load_keydev(uint8_t key[32]);
extern int encrypt_keydev_f1(const uint8_t keydev[32]);
extern int check_keydev_encrypted(const uint8_t pin_token[32]);
extern int resetPinUvAuthToken(void);
extern int resetPersistentPinUvAuthToken(void);

#define FK_VISIBLE_KEYS 10
#define FK_PIN_MAX 63
#define FK_STATUS_MS 2600
#define FK_WORKFLOW_SETTLE_MS 2500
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
    FK_REQUEST_IGNORED,
    FK_REQUEST_PIN_PROMPT,
    FK_REQUEST_PIN_TOKEN,
    FK_REQUEST_PIN_CHANGE,
    FK_REQUEST_USER_OPERATION,
    FK_REQUEST_NEXT_ASSERTION
} fk_request_kind_t;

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
static bool previous_busy, touch_was_down, status_dirty;
static int touch_start_x, touch_start_y, touch_last_x, touch_last_y;
static bool startup_display_ready;
static bool pending_old_pin_legacy;
static fk_request_kind_t active_request_kind = FK_REQUEST_IGNORED;
static uint32_t active_request_fingerprint;
static uint8_t active_ctap_command;
static uint8_t active_client_pin_subcommand;
static bool workflow_active;
static bool cancel_latched;
static bool terminal_status_pending;
static fk_status_t pending_terminal_status;
static uint8_t last_hid_command_seen;
static uint32_t workflow_last_activity;
static bool wrong_pin_notice_pending;
static uint32_t wrong_pin_notice_started;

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
        min_pin = file_get_data(min_pin_file)[0];
    }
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

static bool get_client_pin_subcommand(uint64_t *subcommand)
{
    if (cbor_data == NULL || cbor_len < 2 || cbor_data[0] != CTAP_CLIENT_PIN) {
        return false;
    }

    const uint8_t *payload = cbor_data + 1;
    const size_t payload_length = cbor_len - 1;
    size_t offset = 0;
    uint8_t major = 0;
    uint64_t pairs = 0;

    if (!cbor_read_head(payload, payload_length, &offset, &major, &pairs) || major != 5) {
        return false;
    }

    if (pairs > payload_length) return false;

    for (uint64_t i = 0; i < pairs; ++i) {
        uint8_t key_major = 0;
        uint64_t key = 0;
        if (!cbor_read_head(payload, payload_length, &offset, &key_major, &key) ||
            key_major != 0) {
            return false;
        }

        if (key == 0x02) {
            uint8_t value_major = 0;
            uint64_t value = 0;
            if (!cbor_read_head(payload, payload_length, &offset, &value_major, &value) ||
                value_major != 0) {
                return false;
            }
            *subcommand = value;
            return true;
        }

        if (!cbor_skip_value(payload, payload_length, &offset, 0)) return false;
    }

    return false;
}

static uint32_t current_request_fingerprint(void)
{
    if (cbor_cmd != CTAPHID_CBOR || cbor_data == NULL || cbor_len == 0) return 0;

    uint32_t hash = 2166136261u;
    hash = (hash ^ cbor_cmd) * 16777619u;
    hash = (hash ^ (uint32_t)cbor_len) * 16777619u;

    /*
     * Hash the complete CTAP payload. The first 32 bytes are often identical
     * across different WebAuthn requests (same RP and CBOR map prefix), which
     * caused stale request types and unrelated results to share one status.
     */
    for (size_t i = 0; i < cbor_len; ++i) {
        hash = (hash ^ cbor_data[i]) * 16777619u;
    }
    return hash;
}

static bool ctap_cancel_received(void)
{
    /*
     * Use the live HID command and SDK cancellation flag only. The response
     * buffer is reused and can still contain a previous CTAPHID_ERROR.
     */
    const uint8_t hid_command = last_cmd;
    const bool new_cancel_command =
        hid_command == CTAPHID_CANCEL &&
        last_hid_command_seen != CTAPHID_CANCEL;
    last_hid_command_seen = hid_command;

    const bool exchange_active = previous_busy || workflow_active || is_busy();
    if (!exchange_active) {
        return false;
    }

    return cancel_button || new_cancel_command;
}

static fk_request_kind_t classify_current_request(void)
{
    if (cbor_cmd != CTAPHID_CBOR || cbor_data == NULL || cbor_len == 0) {
        return FK_REQUEST_IGNORED;
    }

    switch (cbor_data[0]) {
        case CTAP_CLIENT_PIN: {
            uint64_t subcommand = 0;
            if (!get_client_pin_subcommand(&subcommand)) return FK_REQUEST_IGNORED;

            switch (subcommand) {
                case 0x02: return FK_REQUEST_PIN_PROMPT;  /* getKeyAgreement starts the PIN exchange */
                case 0x03: return FK_REQUEST_PIN_CHANGE; /* setPIN */
                case 0x04: return FK_REQUEST_PIN_CHANGE; /* changePIN */
                case 0x05: return FK_REQUEST_PIN_TOKEN;  /* getPINToken */
                case 0x09: return FK_REQUEST_PIN_TOKEN;  /* token with permissions */
                default: return FK_REQUEST_IGNORED;
            }
        }

        case CTAP_MAKE_CREDENTIAL:
        case CTAP_GET_ASSERTION:
            return FK_REQUEST_USER_OPERATION;

        case CTAP_GET_NEXT_ASSERTION:
            return FK_REQUEST_NEXT_ASSERTION;

        case CTAP_RESET:
        case CTAP_CREDENTIAL_MGMT:
            return FK_REQUEST_IGNORED;

        default:
            return FK_REQUEST_IGNORED;
    }
}

static void show_live_status(fk_status_t status)
{
    if (view == FK_VIEW_PIN || view == FK_VIEW_DELETE_CONFIRM ||
        view == FK_VIEW_RESET_CONFIRM) {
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
    workflow_last_activity = board_millis();
    show_live_status(FK_STATUS_PROCESSING);
}

static void show_wrong_pin_notice(void)
{
    const uint32_t now = board_millis();
    workflow_active = true;
    terminal_status_pending = false;
    wrong_pin_notice_pending = true;
    wrong_pin_notice_started = now;
    workflow_last_activity = now;
    show_live_status(FK_STATUS_WRONG_PIN);
}

static void finish_ctap_request(void)
{
    const fk_request_kind_t completed_kind = active_request_kind;
    active_request_kind = FK_REQUEST_IGNORED;
    active_request_fingerprint = 0;

    if (cancel_latched || ctap_cancel_received() ||
        (ctap_resp != NULL &&
         (ctap_resp->init.data[0] == CTAP2_ERR_KEEPALIVE_CANCEL ||
          ctap_resp->init.data[0] == CTAP2_ERR_USER_ACTION_TIMEOUT ||
          ctap_resp->init.data[0] == CTAP2_ERR_OPERATION_DENIED))) {
        workflow_active = false;
        terminal_status_pending = false;
        wrong_pin_notice_pending = false;
        show_status(FK_STATUS_CANCELLED);
        return;
    }

    if (ctap_resp == NULL) {
        workflow_active = false;
        terminal_status_pending = false;
        wrong_pin_notice_pending = false;
        show_status(FK_STATUS_ERROR);
        return;
    }

    const uint8_t result = ctap_resp->init.data[0];
    printf("FidoKey: CTAP done cmd=%02X sub=%02X kind=%u resp=%02X status=%02X\n",
           active_ctap_command, active_client_pin_subcommand,
           (unsigned)completed_kind, ctap_resp->init.cmd, result);

    if (needs_power_cycle ||
        result == CTAP2_ERR_PIN_BLOCKED ||
        result == CTAP2_ERR_PIN_AUTH_BLOCKED) {
        workflow_active = false;
        terminal_status_pending = false;
        wrong_pin_notice_pending = false;
        show_status(FK_STATUS_BLOCKED);
        return;
    }

    switch (completed_kind) {
        case FK_REQUEST_PIN_PROMPT:
            if (result == CTAP2_OK) {
                /*
                 * getKeyAgreement completed successfully. The browser can now
                 * ask the user for the PIN; do not report this step as final success.
                 */
                wrong_pin_notice_pending = false;
                workflow_active = true;
                terminal_status_pending = false;
                workflow_last_activity = board_millis();
                show_live_status(FK_STATUS_ENTER_PIN);
            } else {
                wrong_pin_notice_pending = false;
                defer_terminal_status(FK_STATUS_ERROR);
            }
            break;

        case FK_REQUEST_PIN_TOKEN:
            if (result == CTAP2_ERR_PIN_INVALID) {
                /* Show the error briefly, then keep the workflow waiting for a retry. */
                show_wrong_pin_notice();
            } else if (result == CTAP2_OK) {
                /* A valid PIN token is an intermediate step, not authentication success. */
                wrong_pin_notice_pending = false;
                workflow_active = true;
                terminal_status_pending = false;
                workflow_last_activity = board_millis();
                show_live_status(FK_STATUS_PROCESSING);
            } else {
                wrong_pin_notice_pending = false;
                defer_terminal_status(FK_STATUS_ERROR);
            }
            break;

        case FK_REQUEST_PIN_CHANGE:
            if (result == CTAP2_OK) {
                /* setPIN/changePIN is only a setup step; the browser may continue. */
                workflow_active = true;
                terminal_status_pending = false;
                workflow_last_activity = board_millis();
                show_live_status(FK_STATUS_PROCESSING);
            } else {
                defer_terminal_status(result == CTAP2_ERR_PIN_INVALID ?
                                      FK_STATUS_WRONG_PIN : FK_STATUS_ERROR);
            }
            break;

        case FK_REQUEST_USER_OPERATION:
        case FK_REQUEST_NEXT_ASSERTION:
            if (result == CTAP2_ERR_PUAT_REQUIRED ||
                result == CTAP2_ERR_PIN_NOT_SET) {
                /* Keep the PIN prompt visible until the CTAP ClientPIN exchange starts. */
                wrong_pin_notice_pending = false;
                workflow_active = true;
                terminal_status_pending = false;
                workflow_last_activity = board_millis();
                show_live_status(FK_STATUS_ENTER_PIN);
            } else if (result == CTAP2_ERR_PIN_INVALID) {
                show_wrong_pin_notice();
            } else if (result == CTAP2_ERR_PIN_AUTH_INVALID) {
                wrong_pin_notice_pending = false;
                /* Invalid token/auth parameter is not a request to enter the PIN again. */
                defer_terminal_status(FK_STATUS_ERROR);
            } else if (result == CTAP2_OK) {
                /* A successful MC/GA is only a candidate until the CTAP sequence goes quiet. */
                wrong_pin_notice_pending = false;
                defer_terminal_status(FK_STATUS_SUCCESS);
            } else if (result == CTAP2_ERR_OPERATION_PENDING ||
                       result == CTAP2_ERR_USER_ACTION_PENDING) {
                wrong_pin_notice_pending = false;
                workflow_active = true;
                terminal_status_pending = false;
                workflow_last_activity = board_millis();
                show_live_status(FK_STATUS_PROCESSING);
            } else {
                wrong_pin_notice_pending = false;
                defer_terminal_status(FK_STATUS_ERROR);
            }
            break;

        case FK_REQUEST_IGNORED:
        default:
            break;
    }
}
static void poll_fido_status(void)
{
    const bool busy = is_busy();
    const uint32_t now = board_millis();

    if (ctap_cancel_received() && !cancel_latched) {
        printf("FidoKey: CTAPHID_CANCEL received\n");
        cancel_latched = true;
        workflow_active = false;
        terminal_status_pending = false;
        wrong_pin_notice_pending = false;
        show_status(FK_STATUS_CANCELLED);
    }

    if (busy) {
        const uint32_t fingerprint = current_request_fingerprint();
        if (!previous_busy || fingerprint != active_request_fingerprint) {
            active_request_fingerprint = fingerprint;
            active_request_kind = classify_current_request();
            active_ctap_command =
                cbor_cmd == CTAPHID_CBOR && cbor_data != NULL && cbor_len > 0 ?
                cbor_data[0] : 0;
            active_client_pin_subcommand = 0;
            if (active_ctap_command == CTAP_CLIENT_PIN) {
                uint64_t subcommand = 0;
                if (get_client_pin_subcommand(&subcommand)) {
                    active_client_pin_subcommand = (uint8_t)subcommand;
                }
            }

            /*
             * getKeyAgreement is intentionally not displayed as a PIN prompt,
             * but it is the first step of a browser PIN flow. It must cancel a
             * pending success from an earlier CTAP exchange so that success
             * cannot flash before the browser asks for the PIN.
             */
            if (terminal_status_pending &&
                active_ctap_command == CTAP_CLIENT_PIN) {
                terminal_status_pending = false;
                workflow_active = true;
                workflow_last_activity = now;
            }

            if (active_request_kind != FK_REQUEST_IGNORED) {
                cancel_latched = false;
                workflow_active = true;
                workflow_last_activity = now;
                terminal_status_pending = false;
            }
        }

        if (!cancel_latched) {
            if (wrong_pin_notice_pending &&
                now - wrong_pin_notice_started < FK_WRONG_PIN_NOTICE_MS) {
                show_live_status(FK_STATUS_WRONG_PIN);
            } else {
                wrong_pin_notice_pending = false;
                if (is_req_button_pending()) {
                    show_live_status(FK_STATUS_CONFIRM);
                } else {
                    switch (active_request_kind) {
                        case FK_REQUEST_PIN_PROMPT:
                        case FK_REQUEST_USER_OPERATION:
                        case FK_REQUEST_PIN_TOKEN:
                        case FK_REQUEST_PIN_CHANGE:
                        case FK_REQUEST_NEXT_ASSERTION:
                            show_live_status(FK_STATUS_PROCESSING);
                            break;
                        case FK_REQUEST_IGNORED:
                        default:
                            break;
                    }
                }
            }
        }

        previous_busy = true;
        return;
    }

    if (previous_busy) {
        previous_busy = false;
        finish_ctap_request();
    }

    if (cancel_latched && !is_req_button_pending()) {
        /* The SDK's wait_button loop has finished; do not carry CANCEL into the next request. */
        cancel_button = false;
    }

    if (workflow_active) {
        if (wrong_pin_notice_pending &&
            now - wrong_pin_notice_started >= FK_WRONG_PIN_NOTICE_MS) {
            wrong_pin_notice_pending = false;
            show_live_status(FK_STATUS_PROCESSING);
        }

        if (terminal_status_pending &&
            now - workflow_last_activity >= FK_WORKFLOW_SETTLE_MS) {
            const fk_status_t final_status = pending_terminal_status;
            terminal_status_pending = false;
            workflow_active = false;
            wrong_pin_notice_pending = false;
            show_status(final_status);
            return;
        }

        if (now - workflow_last_activity > 90000) {
            /* The browser abandoned the operation without sending CTAPHID_CANCEL. */
            terminal_status_pending = false;
            workflow_active = false;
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

    /* Drop any stale cancellation state left before the UI task starts. */
    last_hid_command_seen = last_cmd;
    cancel_button = false;
    cancel_latched = false;
    wrong_pin_notice_pending = false;

    view = FK_VIEW_KEYS;
    draw_keys_page();

    for (;;) {
        int x = 0;
        int y = 0;
        const bool down = fk_touch_get_point(&x, &y);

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
        poll_fido_status();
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


