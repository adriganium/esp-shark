#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/event_groups.h"


#include "esp_wifi.h"
#include "esp_system.h"
#include "esp_log.h"
#include "nvs_flash.h"

#include <stdio.h>
#include <stdint.h>

#include "lwip/err.h"
#include "lwip/sys.h"




#define CHANNEL 13 // Wifi Channel
static const char *TAG = "wifi sniffer"; // Wifi Tag for ESP_LOG


// Callback function for sniffing
void sniffer_cb(void *buf, wifi_promiscuous_pkt_type_t type)
{
    const wifi_promiscuous_pkt_t *pkt =
        (const wifi_promiscuous_pkt_t *)buf;

    if (type == WIFI_PKT_DATA || type == WIFI_PKT_MGMT) {

        uint16_t len = pkt->rx_ctrl.sig_len;

        //ESP_LOGI(TAG, "type=%d length=%u", type, len);
        printf("WIFI_PKT_DATA:");
        for (int i = 0; i < len; i++) {
            printf("%02X", pkt->payload[i]);
        }
        printf("\n");
    }
}




void wifi_init_sniffer(void)
{
    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT(); // Wifi config object created with default settings
    ESP_ERROR_CHECK(esp_wifi_init(&cfg)); // Wifi init 
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_NULL)); // Set mode to null for passive sniffing
    ESP_ERROR_CHECK(esp_wifi_start() ); // starts wifi
    ESP_ERROR_CHECK(esp_wifi_set_channel(CHANNEL,WIFI_SECOND_CHAN_NONE)); // Setting the channel
    ESP_ERROR_CHECK(esp_wifi_set_promiscuous_rx_cb(sniffer_cb));
    ESP_ERROR_CHECK(esp_wifi_set_promiscuous(true)); // Enable promiscuose mode
    ESP_LOGI(TAG, "wifi_init_sniffer finished."); // finished setup 

}




void app_main(void)
{
    //Initialize NVS
    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
      ESP_ERROR_CHECK(nvs_flash_erase());
      ret = nvs_flash_init();
    }
    ESP_ERROR_CHECK(ret);

    ESP_LOGI(TAG, "ESP_WIFI_MODE_SNIFFER");

    vTaskDelay(100);
    wifi_init_sniffer();


}

