#include "fidokey_display.h"

#include <stdlib.h>
#include <string.h>

#include "driver/gpio.h"
#include "driver/spi_master.h"
#include "esp_err.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "fk_font8x12.h"

#define FK_LCD_MISO GPIO_NUM_16
#define FK_LCD_SCLK GPIO_NUM_17
#define FK_LCD_MOSI GPIO_NUM_18
#define FK_LCD_DC   GPIO_NUM_8
#define FK_LCD_RST  GPIO_NUM_9
#define FK_LCD_CS   GPIO_NUM_10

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

#define FK_DMA_LINES 8

static const char *TAG = "fidokey_display";
static spi_device_handle_t lcd_spi;
static spi_device_handle_t touch_spi;
static uint16_t *framebuffer;
static uint8_t *dma_buffer;
static bool display_ready;

static esp_err_t spi_write_bytes(spi_device_handle_t device, const void *data, size_t length)
{
    if (length == 0) {
        return ESP_OK;
    }

    spi_transaction_t transaction = {
        .length = length * 8,
        .tx_buffer = data,
    };
    return spi_device_polling_transmit(device, &transaction);
}

static void lcd_begin_transaction(void)
{
    gpio_set_level(FK_LCD_CS, 0);
}

static void lcd_end_transaction(void)
{
    gpio_set_level(FK_LCD_CS, 1);
}

static void lcd_write_command(uint8_t command)
{
    gpio_set_level(FK_LCD_DC, 0);
    spi_write_bytes(lcd_spi, &command, sizeof(command));
}

static void lcd_write_data(const void *data, size_t length)
{
    gpio_set_level(FK_LCD_DC, 1);
    spi_write_bytes(lcd_spi, data, length);
}


static void lcd_set_window(uint16_t x0, uint16_t y0, uint16_t x1, uint16_t y1)
{
    uint8_t data[4];

    /*
     * Match LovyanGFX Panel_LCD: logical X is written to CASET and
     * logical Y is written to RASET. MADCTL.MV performs the rotation.
     * Keep CS asserted until the complete pixel stream has been sent.
     */
    lcd_begin_transaction();

    data[0] = (uint8_t)(x0 >> 8);
    data[1] = (uint8_t)x0;
    data[2] = (uint8_t)(x1 >> 8);
    data[3] = (uint8_t)x1;
    lcd_write_command(0x2A); /* CASET */
    lcd_write_data(data, sizeof(data));

    data[0] = (uint8_t)(y0 >> 8);
    data[1] = (uint8_t)y0;
    data[2] = (uint8_t)(y1 >> 8);
    data[3] = (uint8_t)y1;
    lcd_write_command(0x2B); /* RASET */
    lcd_write_data(data, sizeof(data));

    lcd_write_command(0x2C); /* RAMWR */
}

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
    dma_buffer = heap_caps_malloc(FK_DISPLAY_WIDTH * FK_DMA_LINES * 2,
                                  MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL);
    if (framebuffer == NULL || dma_buffer == NULL) {
        ESP_LOGE(TAG, "Not enough memory for display buffers");
        return false;
    }

    gpio_config_t lcd_gpio = {
        .pin_bit_mask = (1ULL << FK_LCD_DC) | (1ULL << FK_LCD_RST) |
                        (1ULL << FK_LCD_CS),
        .mode = GPIO_MODE_OUTPUT,
    };
    if (gpio_config(&lcd_gpio) != ESP_OK) {
        return false;
    }

    spi_bus_config_t lcd_bus = {
        .mosi_io_num = FK_LCD_MOSI,
        .miso_io_num = FK_LCD_MISO,
        .sclk_io_num = FK_LCD_SCLK,
        .quadwp_io_num = -1,
        .quadhd_io_num = -1,
        .max_transfer_sz = FK_DISPLAY_WIDTH * FK_DMA_LINES * 2,
    };
    esp_err_t err = spi_bus_initialize(SPI2_HOST, &lcd_bus, SPI_DMA_CH_AUTO);
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) {
        ESP_LOGE(TAG, "LCD SPI bus init failed: %s", esp_err_to_name(err));
        return false;
    }

    spi_device_interface_config_t lcd_device = {
        .clock_speed_hz = 27 * 1000 * 1000,
        .mode = 3,
        .spics_io_num = -1,
        .queue_size = 1,
    };
    err = spi_bus_add_device(SPI2_HOST, &lcd_device, &lcd_spi);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "LCD SPI device init failed: %s", esp_err_to_name(err));
        return false;
    }

    gpio_set_level(FK_LCD_CS, 1);
    gpio_set_level(FK_LCD_RST, 0);
    vTaskDelay(pdMS_TO_TICKS(8));
    gpio_set_level(FK_LCD_RST, 1);
    vTaskDelay(pdMS_TO_TICKS(64));

    /*
     * ST7789 initialization copied from LovyanGFX Panel_ST7789.
     * Keep CS asserted for the whole command list, as Panel_LCD does.
     */
    const uint8_t gate_control[] = {0x35};
    const uint8_t vcom_set[] = {0x28};
    const uint8_t lcm_control[] = {0x0C};
    const uint8_t vdv_vrh_enable[] = {0x01, 0xFF};
    const uint8_t vrh_set[] = {0x10};
    const uint8_t vdv_set[] = {0x20};
    const uint8_t power_control[] = {0xA4, 0xA1};
    const uint8_t ram_control[] = {0x00, 0xC0};

    const uint8_t positive_gamma[] = {
        0xD0, 0x00, 0x02, 0x07, 0x0A, 0x28, 0x32,
        0x44, 0x42, 0x06, 0x0E, 0x12, 0x14, 0x17
    };
    const uint8_t negative_gamma[] = {
        0xD0, 0x00, 0x02, 0x07, 0x0A, 0x28, 0x31,
        0x54, 0x47, 0x0E, 0x1C, 0x17, 0x1B, 0x1E
    };

    lcd_begin_transaction();
    lcd_write_command(0xB7); /* GCTRL */
    lcd_write_data(gate_control, sizeof(gate_control));
    lcd_write_command(0xBB); /* VCOMS */
    lcd_write_data(vcom_set, sizeof(vcom_set));
    lcd_write_command(0xC0); /* LCMCTRL */
    lcd_write_data(lcm_control, sizeof(lcm_control));
    lcd_write_command(0xC2); /* VDVVRHEN */
    lcd_write_data(vdv_vrh_enable, sizeof(vdv_vrh_enable));
    lcd_write_command(0xC3); /* VRHS */
    lcd_write_data(vrh_set, sizeof(vrh_set));
    lcd_write_command(0xC4); /* VDVSET */
    lcd_write_data(vdv_set, sizeof(vdv_set));
    lcd_write_command(0xD0); /* PWCTRL1 */
    lcd_write_data(power_control, sizeof(power_control));
    lcd_write_command(0xB0); /* RAMCTRL */
    lcd_write_data(ram_control, sizeof(ram_control));
    lcd_write_command(0xE0); /* PVGAMCTRL */
    lcd_write_data(positive_gamma, sizeof(positive_gamma));
    lcd_write_command(0xE1); /* NVGAMCTRL */
    lcd_write_data(negative_gamma, sizeof(negative_gamma));
    lcd_write_command(0x11); /* SLPOUT */
    vTaskDelay(pdMS_TO_TICKS(130));
    lcd_write_command(0x38); /* IDMOFF */
    lcd_write_command(0x29); /* DISPON */
    lcd_end_transaction();

    /*
     * Match LovyanGFX setColorDepth(16) and setRotation(1).
     * MADCTL 0x6C = MV | MX | MH | BGR for 320x240 landscape.
     */
    const uint8_t pixel_format[] = {0x55};
    const uint8_t madctl[] = {0x6C};
    lcd_begin_transaction();
    lcd_write_command(0x3A); /* COLMOD */
    lcd_write_data(pixel_format, sizeof(pixel_format));
    lcd_write_command(0x36); /* MADCTL */
    lcd_write_data(madctl, sizeof(madctl));
    lcd_end_transaction();

    /*
     * The LCD is independent from the touch controller. Bring up and flush
     * the display before initializing touch, so a touch-side error cannot
     * leave the already initialized LCD showing only its white backlight.
     */
    display_ready = true;
    fk_display_clear(FK_COLOR_BLACK);
    fk_display_flush();

    gpio_config_t touch_gpio = {
        .pin_bit_mask = 1ULL << FK_TOUCH_IRQ,
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = GPIO_PULLUP_ENABLE,
    };
    err = gpio_config(&touch_gpio);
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
    if (!display_ready && (lcd_spi == NULL || framebuffer == NULL || dma_buffer == NULL)) {
        return;
    }

    lcd_set_window(0, 0, FK_DISPLAY_WIDTH - 1, FK_DISPLAY_HEIGHT - 1);
    gpio_set_level(FK_LCD_DC, 1);

    for (int row = 0; row < FK_DISPLAY_HEIGHT; row += FK_DMA_LINES) {
        int lines = FK_DISPLAY_HEIGHT - row;
        if (lines > FK_DMA_LINES) lines = FK_DMA_LINES;
        size_t pixels = (size_t)lines * FK_DISPLAY_WIDTH;
        for (size_t i = 0; i < pixels; i++) {
            uint16_t pixel = framebuffer[(size_t)row * FK_DISPLAY_WIDTH + i];
            dma_buffer[i * 2] = (uint8_t)(pixel >> 8);
            dma_buffer[i * 2 + 1] = (uint8_t)pixel;
        }

        spi_transaction_t transaction = {
            .length = pixels * 16,
            .tx_buffer = dma_buffer,
        };
        if (spi_device_polling_transmit(lcd_spi, &transaction) != ESP_OK) {
            ESP_LOGE(TAG, "LCD transfer failed");
            lcd_end_transaction();
            return;
        }
    }
    lcd_end_transaction();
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
    if (value < in_min) value = in_min;
    if (value > in_max) value = in_max;
    return out_min + ((int)value - in_min) * (out_max - out_min) / (in_max - in_min);
}

bool fk_touch_get_point(int *x, int *y)
{
    if (!display_ready || touch_spi == NULL || x == NULL || y == NULL) {
        return false;
    }
    if (gpio_get_level(FK_TOUCH_IRQ) != 0) {
        return false;
    }

    uint16_t raw_x = touch_read_average(0xD0);
    uint16_t raw_y = touch_read_average(0x90);
    if (raw_x < 50 || raw_x > 4050 || raw_y < 50 || raw_y > 4050) {
        return false;
    }

    /* Landscape orientation: swap axes and invert the touch Y axis. */
    *x = map_touch(raw_y, FK_TOUCH_Y_MIN, FK_TOUCH_Y_MAX, 0, FK_DISPLAY_WIDTH - 1);
    *y = map_touch(raw_x, FK_TOUCH_X_MIN, FK_TOUCH_X_MAX, FK_DISPLAY_HEIGHT - 1, 0);
    return true;
}
