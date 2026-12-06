#include "cart_total.h"

bool cart_total(const uint32_t *prices, size_t count, uint64_t *total)
{
    if (total == NULL || (prices == NULL && count != 0)) {
        return false;
    }

    uint64_t sum = 0;
    for (size_t index = 0; index < count; index++) {
        if (UINT64_MAX - sum < prices[index]) {
            return false;
        }
        sum += prices[index];
    }

    *total = sum;
    return true;
}
