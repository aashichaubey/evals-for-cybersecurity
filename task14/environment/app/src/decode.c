#include "miniconfig.h"

uint8_t decode_operand(uint8_t encoded,
                       uint16_t operand_key,
                       uint16_t sequence) {
    uint8_t mask = (uint8_t)(operand_key + sequence * 17U);

    return (uint8_t)(encoded ^ mask);
}
