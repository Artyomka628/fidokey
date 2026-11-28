#pragma once

#include <stdbool.h>
#include <stdint.h>

#define FK_DISPLAY_WIDTH 240
#define FK_DISPLAY_HEIGHT 320

bool fk_display_init(void);
void fk_display_clear(uint16_t color);
void fk_display_fill_rect(int x, int y, int width, int height, uint16_t color);
void fk_display_draw_rect(int x, int y, int width, int height, uint16_t color);
void fk_display_draw_text(int x, int y, const char *text, uint16_t color, uint8_t scale);
void fk_display_flush(void);
bool fk_touch_get_point(int *x, int *y);

#define FK_RGB565(r, g, b) ((uint16_t)((((r) & 0xF8) << 8) | (((g) & 0xFC) << 3) | ((b) >> 3)))
#define FK_COLOR_BLACK   FK_RGB565(0, 0, 0)
#define FK_COLOR_WHITE   FK_RGB565(255, 255, 255)
#define FK_COLOR_RED     FK_RGB565(239, 30, 43)
#define FK_COLOR_GREEN   FK_RGB565(174, 231, 25)
#define FK_COLOR_PURPLE  FK_RGB565(159, 70, 166)
#define FK_COLOR_BLUE    FK_RGB565(61, 70, 199)
#define FK_COLOR_CYAN    FK_RGB565(0, 163, 220)
#define FK_COLOR_SUCCESS FK_RGB565(32, 174, 75)
#define FK_COLOR_ORANGE  FK_RGB565(255, 126, 28)
#define FK_COLOR_DARKRED FK_RGB565(145, 0, 24)
#define FK_COLOR_GREY    FK_RGB565(190, 190, 190)
