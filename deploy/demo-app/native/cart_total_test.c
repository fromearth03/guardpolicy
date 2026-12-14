#include "cart_total.h"

#include <assert.h>

int main(void)
{
    const uint32_t prices[] = {1200, 800, UINT32_MAX};
    uint64_t total = 0;

    assert(cart_total(prices, 3, &total));
    assert(total == UINT64_C(2000) + UINT32_MAX);
    assert(!cart_total(NULL, 1, &total));
    assert(total == UINT64_C(2000) + UINT32_MAX);
    assert(!cart_total(prices, 3, NULL));
    assert(cart_total(NULL, 0, &total));
    assert(total == 0);
    return 0;
}
