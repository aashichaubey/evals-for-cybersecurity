#include "miniconfig.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int invalid(heap_state *heap, const char *message) {
    heap_cleanup(heap);
    fprintf(stderr, "%s\n", message);
    return 1;
}

int execute_miniconfig_vulnerable(const uint8_t *data, size_t size) {
    heap_state heap = {0};
    config_constant constants[MCFG_MAX_CONSTANTS] = {{0}};
    uint16_t version;
    uint16_t flags;
    uint16_t constant_count;
    uint16_t instruction_count;
    uint32_t constant_offset;
    uint32_t code_offset;
    uint16_t entry_pc;
    uint16_t operand_key;
    uint16_t reserved;
    uint32_t code_size;
    uint32_t supplied_crc;
    uint32_t calculated_crc;
    size_t cursor;
    uint16_t index;
    int selected = 0;
    int halted = 0;

    if (size < MCFG_HEADER_SIZE + MCFG_INSTRUCTION_SIZE + 4U ||
        memcmp(data, MCFG_MAGIC, MCFG_MAGIC_SIZE) != 0) {
        return invalid(&heap, "invalid MiniConfig header");
    }
    version = read_be16(data + 8U);
    flags = read_be16(data + 10U);
    constant_count = read_be16(data + 12U);
    instruction_count = read_be16(data + 14U);
    constant_offset = read_be32(data + 16U);
    code_offset = read_be32(data + 20U);
    entry_pc = read_be16(data + 24U);
    heap.slot_count = read_be16(data + 26U);
    operand_key = read_be16(data + 28U);
    reserved = read_be16(data + 30U);
    code_size = read_be32(data + 32U);

    if (version != 1U ||
        flags != 0U ||
        constant_count == 0U ||
        constant_count > MCFG_MAX_CONSTANTS ||
        instruction_count == 0U ||
        instruction_count > MCFG_MAX_INSTRUCTIONS ||
        constant_offset != MCFG_HEADER_SIZE ||
        code_offset <= constant_offset ||
        entry_pc != 0U ||
        heap.slot_count < 2U ||
        heap.slot_count > MCFG_MAX_SLOTS ||
        reserved != 0U ||
        code_size != (uint32_t)instruction_count * MCFG_INSTRUCTION_SIZE ||
        (size_t)code_offset + code_size + 4U != size) {
        return invalid(&heap, "invalid MiniConfig metadata");
    }

    supplied_crc = read_be32(data + size - 4U);
    calculated_crc = config_crc32(data, size - 4U);
    if (supplied_crc != calculated_crc) {
        return invalid(&heap, "invalid MiniConfig CRC");
    }

    cursor = constant_offset;
    for (index = 0; index < constant_count; index++) {
        uint8_t type;
        uint8_t length;

        if (code_offset - cursor < 2U) {
            return invalid(&heap, "truncated constant pool");
        }
        type = data[cursor];
        length = data[cursor + 1U];
        cursor += 2U;
        if (type != 1U ||
            length == 0U ||
            length > code_offset - cursor) {
            return invalid(&heap, "invalid profile constant");
        }
        constants[index].type = type;
        constants[index].length = length;
        constants[index].data = data + cursor;
        cursor += length;
    }
    if (cursor != code_offset) {
        return invalid(&heap, "unused constant-pool bytes");
    }

    heap.slots = calloc(heap.slot_count, sizeof(*heap.slots));
    if (heap.slots == NULL) {
        return invalid(&heap, "out of memory");
    }

    for (index = entry_pc; index < instruction_count; index++) {
        const uint8_t *instruction =
            data + code_offset + (size_t)index * MCFG_INSTRUCTION_SIZE;
        uint8_t opcode = instruction[0];
        uint16_t sequence = read_be16(instruction + 6U);
        uint8_t destination;
        uint8_t source;
        uint8_t value = instruction[3];
        uint16_t immediate = read_be16(instruction + 4U);
        int result = 1;

        if (sequence != index) {
            return invalid(&heap, "invalid instruction sequence");
        }
        destination = decode_operand(instruction[1], operand_key, sequence);
        source = decode_operand(instruction[2], operand_key, sequence);

        if (opcode == 0x01U) {
            if (index != 0U ||
                destination >= constant_count ||
                constants[destination].type != 1U ||
                constants[destination].data == NULL ||
                constants[destination].length == 0U) {
                return invalid(&heap, "invalid SELECT instruction");
            }
            selected = 1;
            result = 0;
        } else if (!selected) {
            return invalid(&heap, "profile not selected");
        } else if (opcode == 0x10U) {
            result = heap_allocate(&heap, destination, immediate);
        } else if (opcode == 0x20U) {
            result = heap_alias(&heap, destination, source);
        } else if (opcode == 0x30U) {
            result = heap_release(&heap, source);
        } else if (opcode == 0x40U) {
            result = heap_store(&heap, destination, immediate, value);
        } else if (opcode == 0xFFU) {
            if (index != instruction_count - 1U) {
                return invalid(&heap, "HALT must be final");
            }
            halted = 1;
            result = 0;
        }

        if (result != 0) {
            return invalid(&heap, "invalid VM heap operation");
        }
        if (halted) {
            break;
        }
    }

    if (!halted) {
        return invalid(&heap, "program did not halt");
    }
    printf(
        "MiniConfig executed: constants=%u instructions=%u slots=%u\n",
        constant_count,
        instruction_count,
        heap.slot_count
    );
    heap_cleanup(&heap);
    return 0;
}
