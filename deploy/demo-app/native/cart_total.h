#ifndef GP_CART_TOTAL_H
#define GP_CART_TOTAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Sums prices in cents. On failure, leaves the output unchanged. */
bool cart_total(const uint32_t *prices, size_t count, uint64_t *total);

#endif
