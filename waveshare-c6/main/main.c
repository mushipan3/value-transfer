#include <stdio.h>
#include <inttypes.h>
#include "esp_err.h"
#include "esp_check.h"
#include "esp_log.h"
#include "nvs_flash.h"
#include "esp_lvgl_port.h"
#include "bsp_display.h"
#include "bsp_touch.h"
#include "bsp_i2c.h"
#include "bsp_spi.h"

#include "tee_wallet.h"

static const char *TAG = "vt_main";

/* Landscape 320x172 (same hardware as ratecaputa) */
#define LCD_H_RES              320
#define LCD_V_RES              172
#define LCD_DRAW_BUFF_HEIGHT   50
#define LCD_DRAW_BUFF_DOUBLE   1

static esp_lcd_panel_io_handle_t io_handle   = NULL;
static esp_lcd_panel_handle_t   panel_handle = NULL;
static esp_lcd_touch_handle_t   touch_handle = NULL;
static lv_display_t            *lvgl_disp    = NULL;

LV_FONT_DECLARE(lv_font_jp_16);

/* ─── UI state ─── */
static lv_obj_t *lbl_balance = NULL;
static lv_obj_t *lbl_status  = NULL;

static void refresh_balance(void)
{
    uint32_t balance = 0;
    esp_err_t err = vt_wallet_get_balance(&balance);
    if (err == ESP_OK && lbl_balance) {
        char buf[32];
        snprintf(buf, sizeof(buf), "残高: %" PRIu32 " JPY", balance);
        lv_label_set_text(lbl_balance, buf);
    }
}

static void btn_generate_cb(lv_event_t *e)
{
    (void)e;
    /* Generate a test token: 1000 JPY, 5 hops, no expiry */
    vt_token_t token;
    esp_err_t err = vt_wallet_generate_token(1000, "JPY", 5, 0, &token);
    if (err == ESP_OK) {
        ESP_LOGI(TAG, "Token generated OK");
        if (lbl_status) lv_label_set_text(lbl_status, "発行 OK");
    } else {
        ESP_LOGE(TAG, "Token gen failed: %s", esp_err_to_name(err));
        if (lbl_status) lv_label_set_text(lbl_status, "発行 NG");
    }
    refresh_balance();
}

static void create_wallet_ui(void)
{
    lv_obj_t *scr = lv_scr_act();
    lv_obj_set_style_bg_color(scr, lv_color_hex(0x1a1a2e), LV_PART_MAIN);

    /* Title */
    lv_obj_t *title = lv_label_create(scr);
    lv_label_set_text(title, "VT ウォレット");
    lv_obj_set_style_text_color(title, lv_color_hex(0xFFFFFF), LV_PART_MAIN);
    lv_obj_set_style_text_font(title, &lv_font_jp_16, LV_PART_MAIN);
    lv_obj_align(title, LV_ALIGN_TOP_MID, 0, 6);

    /* Balance label */
    lbl_balance = lv_label_create(scr);
    lv_label_set_text(lbl_balance, "残高: -- JPY");
    lv_obj_set_style_text_color(lbl_balance, lv_color_hex(0x00E5FF), LV_PART_MAIN);
    lv_obj_set_style_text_font(lbl_balance, &lv_font_jp_16, LV_PART_MAIN);
    lv_obj_align(lbl_balance, LV_ALIGN_TOP_MID, 0, 35);

    /* Status label */
    lbl_status = lv_label_create(scr);
    lv_label_set_text(lbl_status, "");
    lv_obj_set_style_text_color(lbl_status, lv_color_hex(0xAAAAAA), LV_PART_MAIN);
    lv_obj_set_style_text_font(lbl_status, &lv_font_jp_16, LV_PART_MAIN);
    lv_obj_align(lbl_status, LV_ALIGN_TOP_MID, 0, 60);

    /* "発行" button – generate test token */
    lv_obj_t *btn = lv_btn_create(scr);
    lv_obj_set_size(btn, 130, 50);
    lv_obj_align(btn, LV_ALIGN_BOTTOM_LEFT, 10, -10);
    lv_obj_set_style_bg_color(btn, lv_color_hex(0x2196F3), LV_PART_MAIN);
    lv_obj_set_style_radius(btn, 8, LV_PART_MAIN);
    lv_obj_add_event_cb(btn, btn_generate_cb, LV_EVENT_CLICKED, NULL);

    lv_obj_t *btn_lbl = lv_label_create(btn);
    lv_label_set_text(btn_lbl, "発行(テスト)");
    lv_obj_set_style_text_color(btn_lbl, lv_color_hex(0xFFFFFF), LV_PART_MAIN);
    lv_obj_set_style_text_font(btn_lbl, &lv_font_jp_16, LV_PART_MAIN);
    lv_obj_center(btn_lbl);
}

static esp_err_t app_lvgl_init(void)
{
    const lvgl_port_cfg_t lvgl_cfg = {
        .task_priority     = 4,
        .task_stack        = 1024 * 10,
        .task_affinity     = -1,
        .task_max_sleep_ms = 500,
        .timer_period_ms   = 5,
    };
    ESP_RETURN_ON_ERROR(lvgl_port_init(&lvgl_cfg), TAG, "LVGL port init failed");

    lvgl_port_display_cfg_t disp_cfg = {
        .io_handle     = io_handle,
        .panel_handle  = panel_handle,
        .buffer_size   = LCD_H_RES * LCD_DRAW_BUFF_HEIGHT,
        .double_buffer = LCD_DRAW_BUFF_DOUBLE,
        .hres          = LCD_H_RES,
        .vres          = LCD_V_RES,
        .monochrome    = false,
        .rotation      = { .swap_xy = true, .mirror_x = true, .mirror_y = false },
        .flags         = { .buff_dma = true,
#if LVGL_VERSION_MAJOR >= 9
                           .swap_bytes = true,
#endif
        },
    };
    ESP_ERROR_CHECK(esp_lcd_panel_set_gap(panel_handle, 0, 34));
    lvgl_disp = lvgl_port_add_disp(&disp_cfg);

    const lvgl_port_touch_cfg_t touch_cfg = {
        .disp   = lvgl_disp,
        .handle = touch_handle,
    };
    lvgl_port_add_touch(&touch_cfg);

    return ESP_OK;
}

void app_main(void)
{
    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        ret = nvs_flash_init();
    }
    ESP_ERROR_CHECK(ret);

    /* Initialize TEE wallet (generates keypair on first boot) */
    ret = vt_wallet_init();
    if (ret != ESP_OK) {
        ESP_LOGW(TAG, "vt_wallet_init: %s", esp_err_to_name(ret));
    } else {
        uint8_t pubkey[VT_PUBKEY_LEN];
        if (vt_wallet_get_pubkey(pubkey) == ESP_OK) {
            ESP_LOG_BUFFER_HEX(TAG, pubkey, VT_PUBKEY_LEN);
        }
    }

    /* Display stack */
    i2c_master_bus_handle_t i2c_bus = bsp_i2c_init();
    bsp_spi_init();
    bsp_display_init(&io_handle, &panel_handle, LCD_H_RES * LCD_DRAW_BUFF_HEIGHT);
    bsp_touch_init(&touch_handle, i2c_bus, LCD_H_RES, LCD_V_RES, 90);

    ESP_ERROR_CHECK(app_lvgl_init());
    bsp_display_brightness_init();
    bsp_display_set_brightness(100);

    if (lvgl_port_lock(0)) {
        create_wallet_ui();
        refresh_balance();
        lvgl_port_unlock();
    }

    ESP_LOGI(TAG, "Value Transfer wallet started");
}
