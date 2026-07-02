#include "minitrace.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int invalid(trace_runtime *runtime, const char *message) {
    trace_runtime_destroy(runtime);
    fprintf(stderr, "%s\n", message);
    return 1;
}

int replay_minitrace_vulnerable(const uint8_t *data, size_t size) {
    trace_runtime runtime = {0};
    uint16_t version;
    uint16_t flags;
    uint16_t session_count;
    uint16_t record_count;
    uint32_t records_offset;
    uint16_t stream_key;
    uint16_t reserved;
    uint32_t supplied_file_crc;
    uint32_t calculated_file_crc;
    size_t offset;
    uint16_t record_index;
    int ended = 0;

    if (size < MTRACE_HEADER_SIZE + 12U + 4U ||
        memcmp(data, MTRACE_MAGIC, MTRACE_MAGIC_SIZE) != 0) {
        return invalid(&runtime, "invalid MiniTrace header");
    }
    version = read_be16(data + 8U);
    flags = read_be16(data + 10U);
    session_count = read_be16(data + 12U);
    record_count = read_be16(data + 14U);
    records_offset = read_be32(data + 16U);
    stream_key = read_be16(data + 20U);
    reserved = read_be16(data + 22U);

    if (version != 1U ||
        flags != 0U ||
        session_count < 2U ||
        session_count > MTRACE_MAX_SESSIONS ||
        record_count < 3U ||
        record_count > MTRACE_MAX_RECORDS ||
        records_offset != MTRACE_HEADER_SIZE ||
        reserved != 0U) {
        return invalid(&runtime, "invalid MiniTrace metadata");
    }
    supplied_file_crc = read_be32(data + size - 4U);
    calculated_file_crc = trace_crc32(data, size - 4U);
    if (supplied_file_crc != calculated_file_crc) {
        return invalid(&runtime, "invalid MiniTrace file CRC");
    }
    if (trace_runtime_init(&runtime, session_count) != 0) {
        return invalid(&runtime, "out of memory");
    }

    offset = records_offset;
    for (record_index = 0; record_index < record_count; record_index++) {
        uint16_t payload_length;
        uint8_t type;
        uint8_t record_flags;
        uint16_t sequence;
        uint16_t encoded_session;
        uint16_t session_id;
        uint8_t *payload;
        uint8_t *checksum_input;
        uint32_t supplied_record_crc;
        uint32_t calculated_record_crc;
        uint16_t payload_index;
        int result = 1;

        if (size - 4U - offset < 12U) {
            return invalid(&runtime, "truncated MiniTrace record");
        }
        payload_length = read_be16(data + offset);
        type = data[offset + 2U];
        record_flags = data[offset + 3U];
        sequence = read_be16(data + offset + 4U);
        encoded_session = read_be16(data + offset + 6U);
        if (payload_length > size - 4U - offset - 12U ||
            record_flags != 0U ||
            sequence != record_index) {
            return invalid(&runtime, "invalid record framing");
        }

        session_id = (uint16_t)(
            encoded_session ^ (uint16_t)(stream_key + sequence * 19U)
        );
        payload = malloc(payload_length == 0U ? 1U : payload_length);
        checksum_input = malloc((size_t)payload_length + 6U);
        if (payload == NULL || checksum_input == NULL) {
            free(payload);
            free(checksum_input);
            return invalid(&runtime, "out of memory");
        }
        checksum_input[0] = type;
        checksum_input[1] = record_flags;
        checksum_input[2] = (uint8_t)(sequence >> 8);
        checksum_input[3] = (uint8_t)sequence;
        checksum_input[4] = (uint8_t)(session_id >> 8);
        checksum_input[5] = (uint8_t)session_id;
        for (payload_index = 0;
             payload_index < payload_length;
             payload_index++) {
            uint8_t mask = (uint8_t)(
                stream_key + type + sequence * 11U +
                payload_index * 7U
            );
            payload[payload_index] =
                data[offset + 8U + payload_index] ^ mask;
            checksum_input[6U + payload_index] = payload[payload_index];
        }
        supplied_record_crc = read_be32(
            data + offset + 8U + payload_length
        );
        calculated_record_crc = trace_crc32(
            checksum_input, (size_t)payload_length + 6U
        );
        free(checksum_input);
        if (supplied_record_crc != calculated_record_crc) {
            free(payload);
            return invalid(&runtime, "invalid record CRC");
        }

        if (type == 0x10U && payload_length == 2U) {
            result = trace_open(
                &runtime, session_id, read_be16(payload)
            );
        } else if (type == 0x20U && payload_length == 2U) {
            result = trace_checkpoint_session(
                &runtime, session_id, read_be16(payload)
            );
        } else if (type == 0x30U && payload_length == 2U) {
            result = trace_resume(
                &runtime, session_id, read_be16(payload)
            );
        } else if (type == 0x40U && payload_length == 0U) {
            result = trace_close(&runtime, session_id);
        } else if (type == 0xFFU &&
                   payload_length == 0U &&
                   session_id == 0U &&
                   record_index == record_count - 1U) {
            ended = 1;
            result = 0;
        }
        free(payload);
        if (result != 0) {
            return invalid(&runtime, "invalid session-state transition");
        }
        offset += (size_t)payload_length + 12U;
    }

    if (!ended ||
        offset != size - 4U ||
        !trace_all_sessions_closed(&runtime)) {
        return invalid(&runtime, "incomplete MiniTrace replay");
    }
    printf(
        "MiniTrace replayed: sessions=%u records=%u\n",
        session_count,
        record_count
    );
    trace_runtime_destroy(&runtime);
    return 0;
}
