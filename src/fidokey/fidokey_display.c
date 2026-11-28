#include "fidokey_display.h"

#include <stdlib.h>
#include <string.h>

#include "driver/gpio.h"
#include "driver/spi_master.h"
#include "esp_err.h"
#include "esp_heap_caps.h"
#include "esp_log.h"

#include "fk_font8x12.h"

#define FK_TOUCH_IRQ  GPIO_NUM_4
#define FK_TOUCH_MISO GPIO_NUM_5
#define FK_TOUCH_MOSI GPIO_NUM_6
#define FK_TOUCH_CS   GPIO_NUM_7
#define FK_TOUCH_CLK  GPIO_NUM_15

/* Adjust these four limits if the touch panel calibration differs. */
#define FK_TOUCH_X_MIN 250
#define FK_TOUCH_X_MAX 3800
#define FK_TOUCH_Y_MIN 250
#define FK_TOUCH_Y_MAX 3800

static const char *TAG = "fidokey_display";
static spi_device_handle_t touch_spi;
static uint16_t *framebuffer;
static bool display_ready;

extern bool fk_lgfx_init(void);
extern void fk_lgfx_flush(const uint16_t *pixels);

static uint32_t utf8_next(const char **text)
{
    const uint8_t *p = (const uint8_t *)*text;
    uint32_t codepoint;

    if (p[0] < 0x80) {
        *text += 1;
        return p[0];
    }
    if ((p[0] & 0xE0) == 0xC0 && p[1] != 0) {
        codepoint = ((uint32_t)(p[0] & 0x1F) << 6) | (p[1] & 0x3F);
        *text += 2;
        return codepoint;
    }
    if ((p[0] & 0xF0) == 0xE0 && p[1] != 0 && p[2] != 0) {
        codepoint = ((uint32_t)(p[0] & 0x0F) << 12) |
                    ((uint32_t)(p[1] & 0x3F) << 6) | (p[2] & 0x3F);
        *text += 3;
        return codepoint;
    }
    *text += 1;
    return '?';
}

static int font_index(uint32_t codepoint)
{
    if (codepoint >= 32 && codepoint <= 126) {
        return (int)(codepoint - 32);
    }

    const int cyrillic_offset = 95;
    if (codepoint == 0x401) { /* Ё */
        return cyrillic_offset + 6;
    }
    if (codepoint >= 0x410 && codepoint <= 0x415) {
        return cyrillic_offset + (int)(codepoint - 0x410);
    }
    if (codepoint >= 0x416 && codepoint <= 0x42F) {
        return cyrillic_offset + (int)(codepoint - 0x410) + 1;
    }
    if (codepoint == 0x451) { /* ё */
        return cyrillic_offset + 33 + 6;
    }
    if (codepoint >= 0x430 && codepoint <= 0x435) {
        return cyrillic_offset + 33 + (int)(codepoint - 0x430);
    }
    if (codepoint >= 0x436 && codepoint <= 0x44F) {
        return cyrillic_offset + 33 + (int)(codepoint - 0x430) + 1;
    }
    return (int)('?'-32);
}

static void draw_glyph(int x, int y, uint32_t codepoint, uint16_t color, uint8_t scale)
{
    int index = font_index(codepoint);
    if (index < 0 || index >= FK_FONT8X12_COUNT) {
        index = '?' - 32;
    }

    const uint8_t *rows = fk_font8x12[index];
    for (int row = 0; row < 12; row++) {
        uint8_t bits = rows[row];
        for (int column = 0; column < 8; column++) {
            if ((bits & (1U << (7 - column))) != 0) {
                fk_display_fill_rect(x + column * scale, y + row * scale,
                                     scale, scale, color);
            }
        }
    }
}

bool fk_display_init(void)
{
    if (display_ready) {
        return true;
    }

    framebuffer = heap_caps_calloc(FK_DISPLAY_WIDTH * FK_DISPLAY_HEIGHT,
                                   sizeof(uint16_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (framebuffer == NULL) {
        framebuffer = heap_caps_calloc(FK_DISPLAY_WIDTH * FK_DISPLAY_HEIGHT,
                                       sizeof(uint16_t), MALLOC_CAP_8BIT);
    }
    if (framebuffer == NULL) {
        ESP_LOGE(TAG, "Not enough memory for the display framebuffer");
        return false;
    }

    if (!fk_lgfx_init()) {
        ESP_LOGE(TAG, "LovyanGFX ST7789 initialization failed");
        return false;
    }

    display_ready = true;
    fk_display_clear(FK_COLOR_BLACK);
    fk_display_flush();

    gpio_config_t touch_gpio = {
        .pin_bit_mask = 1ULL << FK_TOUCH_IRQ,
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = GPIO_PULLUP_ENABLE,
    };
    esp_err_t err = gpio_config(&touch_gpio);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "Touch IRQ GPIO init failed; display remains available: %s",
                 esp_err_to_name(err));
        return true;
    }

    spi_bus_config_t touch_bus = {
        .mosi_io_num = FK_TOUCH_MOSI,
        .miso_io_num = FK_TOUCH_MISO,
        .sclk_io_num = FK_TOUCH_CLK,
        .quadwp_io_num = -1,
        .quadhd_io_num = -1,
        .max_transfer_sz = 8,
    };
    err = spi_bus_initialize(SPI3_HOST, &touch_bus, SPI_DMA_CH_AUTO);
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) {
        ESP_LOGW(TAG, "Touch SPI bus init failed; display remains available: %s",
                 esp_err_to_name(err));
        return true;
    }

    spi_device_interface_config_t touch_device = {
        .clock_speed_hz = 2 * 1000 * 1000,
        .mode = 0,
        .spics_io_num = FK_TOUCH_CS,
        .queue_size = 1,
    };
    err = spi_bus_add_device(SPI3_HOST, &touch_device, &touch_spi);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "Touch SPI device init failed; display remains available: %s",
                 esp_err_to_name(err));
        return true;
    }

    ESP_LOGI(TAG, "ST7789 initialized; XPT2046 touch is available");
    return true;
}

void fk_display_clear(uint16_t color)
{
    if (framebuffer == NULL) {
        return;
    }
    for (size_t i = 0; i < FK_DISPLAY_WIDTH * FK_DISPLAY_HEIGHT; i++) {
        framebuffer[i] = color;
    }
}

void fk_display_fill_rect(int x, int y, int width, int height, uint16_t color)
{
    if (framebuffer == NULL || width <= 0 || height <= 0) {
        return;
    }

    int x0 = x < 0 ? 0 : x;
    int y0 = y < 0 ? 0 : y;
    int x1 = x + width;
    int y1 = y + height;
    if (x1 > FK_DISPLAY_WIDTH) x1 = FK_DISPLAY_WIDTH;
    if (y1 > FK_DISPLAY_HEIGHT) y1 = FK_DISPLAY_HEIGHT;
    if (x0 >= x1 || y0 >= y1) {
        return;
    }

    for (int row = y0; row < y1; row++) {
        uint16_t *line = framebuffer + row * FK_DISPLAY_WIDTH + x0;
        for (int column = x0; column < x1; column++) {
            *line++ = color;
        }
    }
}

void fk_display_draw_rect(int x, int y, int width, int height, uint16_t color)
{
    fk_display_fill_rect(x, y, width, 1, color);
    fk_display_fill_rect(x, y + height - 1, width, 1, color);
    fk_display_fill_rect(x, y, 1, height, color);
    fk_display_fill_rect(x + width - 1, y, 1, height, color);
}

void fk_display_draw_text(int x, int y, const char *text, uint16_t color, uint8_t scale)
{
    if (text == NULL || scale == 0) {
        return;
    }

    int cursor_x = x;
    while (*text != '\0') {
        uint32_t codepoint = utf8_next(&text);
        if (codepoint == '\n') {
            cursor_x = x;
            y += 12 * scale;
            continue;
        }
        draw_glyph(cursor_x, y, codepoint, color, scale);
        cursor_x += 8 * scale;
    }
}

void fk_display_flush(void)
{
    if (!display_ready || framebuffer == NULL) {
        return;
    }

    fk_lgfx_flush(framebuffer);
}

static uint16_t touch_read_adc(uint8_t command)
{
    uint8_t tx[3] = { command, 0, 0 };
    uint8_t rx[3] = { 0 };
    spi_transaction_t transaction = {
        .length = 24,
        .tx_buffer = tx,
        .rx_buffer = rx,
    };
    if (spi_device_polling_transmit(touch_spi, &transaction) != ESP_OK) {
        return 0;
    }
    return (uint16_t)((((uint16_t)rx[1] << 8) | rx[2]) >> 3) & 0x0FFF;
}

static uint16_t touch_read_average(uint8_t command)
{
    uint32_t total = 0;
    for (int i = 0; i < 5; i++) {
        total += touch_read_adc(command);
    }
    return (uint16_t)(total / 5);
}

static int map_touch(uint16_t value, int in_min, int in_max, int out_min, int out_max)
{
    if (in_min == in_max) {
        return out_min;
    }

    const int lower = in_min < in_max ? in_min : in_max;
    const int upper = in_min > in_max ? in_min : in_max;
    int sample = value;
    if (sample < lower) sample = lower;
    if (sample > upper) sample = upper;

    return out_min + (sample - in_min) * (out_max - out_min) / (in_max - in_min);
}

bool fk_touch_get_point(int *x, int *y)
{
    if (!display_ready || touch_spi == NULL || x == NULL || y == NULL) {
        return false;
    }
    static bool logged_touch;
    if (gpio_get_level(FK_TOUCH_IRQ) != 0) {
        logged_touch = false;
        return false;
    }

    /*
     * XPT2046 channel selection: 0x90 reads the X plate and 0xD0 reads
     * the Y plate. The previous firmware had these two commands reversed.
     */
    uint16_t raw_x = touch_read_average(0x90);
    uint16_t raw_y = touch_read_average(0xD0);
    if (raw_x < 50 || raw_x > 4050 || raw_y < 50 || raw_y > 4050) {
        return false;
    }

    /*
     * In the usual portrait mounting, raw X runs right-to-left while raw Y
     * runs top-to-bottom. Reversed calibration endpoints handle the X flip.
     */
    *x = map_touch(raw_x, FK_TOUCH_X_MAX, FK_TOUCH_X_MIN, 0, FK_DISPLAY_WIDTH - 1);
    *y = map_touch(raw_y, FK_TOUCH_Y_MIN, FK_TOUCH_Y_MAX, 0, FK_DISPLAY_HEIGHT - 1);

    if (!logged_touch) {
        ESP_LOGI(TAG, "Touch raw: x=%u y=%u -> screen: x=%d y=%d",
                 raw_x, raw_y, *x, *y);
        logged_touch = true;
    }
    return true;
}
