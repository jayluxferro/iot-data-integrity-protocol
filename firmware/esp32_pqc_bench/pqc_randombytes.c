#include <stddef.h>
#include <stdint.h>
#include "esp_random.h"

void pqc_randombytes(uint8_t *out, size_t outlen) {
    esp_fill_random(out, outlen);
}
