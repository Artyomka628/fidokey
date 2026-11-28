#define LGFX_USE_V1
#include <LovyanGFX.hpp>

#include "fidokey_display.h"
#include "esp_log.h"

static const char *TAG = "fidokey_lgfx";

class FKLGFX : public lgfx::LGFX_Device {
    lgfx::Panel_ST7789 _panel;
    lgfx::Bus_SPI _bus;

public:
    FKLGFX() {
        {
            auto cfg = _bus.config();

            cfg.spi_host = SPI2_HOST;
            cfg.spi_mode = 3;
            cfg.freq_write = 27000000;
            cfg.freq_read = 16000000;
            cfg.spi_3wire = false;
            cfg.use_lock = true;
            cfg.dma_channel = SPI_DMA_CH_AUTO;

            cfg.pin_sclk = 17;
            cfg.pin_mosi = 18;
            cfg.pin_miso = 16;
            cfg.pin_dc = 8;

            _bus.config(cfg);
            _panel.setBus(&_bus);
        }

        {
            auto cfg = _panel.config();

            cfg.pin_cs = 10;
            cfg.pin_rst = 9;
            cfg.pin_busy = -1;

            cfg.panel_width = 240;
            cfg.panel_height = 320;
            cfg.offset_x = 0;
            cfg.offset_y = 0;
            cfg.offset_rotation = 0;

            cfg.readable = false;
            cfg.invert = false;
            cfg.rgb_order = false;
            cfg.dlen_16bit = false;
            cfg.bus_shared = false;

            _panel.config(cfg);
        }

        setPanel(&_panel);
    }
};

static FKLGFX display;
static bool display_initialized = false;

extern "C" bool fk_lgfx_init(void)
{
    if (display_initialized) {
        return true;
    }

    if (!display.init()) {
        ESP_LOGE(TAG, "LovyanGFX display.init() failed");
        return false;
    }

    display.setColorDepth(16);
    display.setRotation(0);
    /* The framebuffer is RGB565 in little-endian memory order. */
    display.setSwapBytes(true);
    display.fillScreen(static_cast<uint16_t>(0x0000));

    display_initialized = true;
    ESP_LOGI(TAG, "ST7789 ready: SPI2, mode 3, 27 MHz, portrait 240x320");
    return true;
}

extern "C" void fk_lgfx_flush(const uint16_t *pixels)
{
    if (!display_initialized || pixels == nullptr) {
        return;
    }

    display.pushImage(0, 0, FK_DISPLAY_WIDTH, FK_DISPLAY_HEIGHT, pixels);
}
