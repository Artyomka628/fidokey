#include <stdbool.h>

#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"
#include "freertos/portmacro.h"

#define FK_PRESENCE_CONFIRMED_BIT (1U << 0)
#define FK_PRESENCE_CANCELLED_BIT (1U << 1)
#define FK_PRESENCE_TIMEOUT_MS 30000U

static EventGroupHandle_t presence_events;
static portMUX_TYPE presence_mux = portMUX_INITIALIZER_UNLOCKED;
static bool presence_pending;
static bool presence_cancelled;

extern bool fidokey_ctap_cancel_requested(void);

bool fidokey_presence_init(void)
{
    if (presence_events == NULL) {
        presence_events = xEventGroupCreate();
    }
    return presence_events != NULL;
}

bool fidokey_presence_is_pending(void)
{
    bool pending;

    portENTER_CRITICAL(&presence_mux);
    pending = presence_pending && !presence_cancelled;
    portEXIT_CRITICAL(&presence_mux);

    return pending;
}

void fidokey_presence_confirm(void)
{
    bool can_confirm;

    portENTER_CRITICAL(&presence_mux);
    can_confirm = presence_pending && !presence_cancelled;
    portEXIT_CRITICAL(&presence_mux);

    if (can_confirm && presence_events != NULL) {
        xEventGroupSetBits(presence_events, FK_PRESENCE_CONFIRMED_BIT);
    }
}

void fidokey_presence_cancel(void)
{
    bool wake_waiter;

    portENTER_CRITICAL(&presence_mux);
    presence_cancelled = true;
    wake_waiter = presence_pending;
    portEXIT_CRITICAL(&presence_mux);

    if (wake_waiter && presence_events != NULL) {
        xEventGroupSetBits(presence_events, FK_PRESENCE_CANCELLED_BIT);
    }
}

bool fidokey_check_user_presence(void)
{
    if (presence_events == NULL) {
        return false;
    }

    xEventGroupClearBits(presence_events,
                         FK_PRESENCE_CONFIRMED_BIT | FK_PRESENCE_CANCELLED_BIT);

    portENTER_CRITICAL(&presence_mux);
    presence_pending = true;
    presence_cancelled = false;
    portEXIT_CRITICAL(&presence_mux);

    /*
     * Close the race where the host sends CANCEL just before presence_pending
     * becomes visible to fidokey_presence_cancel().
     */
    if (fidokey_ctap_cancel_requested()) {
        fidokey_presence_cancel();
    }

    const EventBits_t bits = xEventGroupWaitBits(
        presence_events,
        FK_PRESENCE_CONFIRMED_BIT | FK_PRESENCE_CANCELLED_BIT,
        pdTRUE,
        pdFALSE,
        pdMS_TO_TICKS(FK_PRESENCE_TIMEOUT_MS));

    const bool host_cancelled = fidokey_ctap_cancel_requested();

    portENTER_CRITICAL(&presence_mux);
    const bool cancelled = presence_cancelled ||
                           (bits & FK_PRESENCE_CANCELLED_BIT) != 0;
    presence_pending = false;
    presence_cancelled = false;
    portEXIT_CRITICAL(&presence_mux);

    return (bits & FK_PRESENCE_CONFIRMED_BIT) != 0 &&
           !cancelled && !host_cancelled;
}
