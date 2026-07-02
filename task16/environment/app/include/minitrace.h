#ifndef MINITRACE_H
#define MINITRACE_H

#include <stddef.h>
#include <stdint.h>

#define MTRACE_MAGIC "MTRACE1\0"
#define MTRACE_MAGIC_SIZE 8U
#define MTRACE_HEADER_SIZE 24U
#define MTRACE_MAX_SESSIONS 8U
#define MTRACE_MAX_RECORDS 32U
#define MTRACE_MAX_CHECKPOINTS 4U

typedef struct {
    uint8_t *context;
    size_t context_size;
    int active;
    int owns_context;
} trace_session;

typedef struct {
    uint8_t *context;
    size_t context_size;
    int valid;
    int transferable_owner;
} trace_checkpoint;

typedef struct {
    trace_session *sessions;
    uint16_t session_count;
    trace_checkpoint checkpoints[MTRACE_MAX_CHECKPOINTS];
} trace_runtime;

uint16_t read_be16(const uint8_t *data);
uint32_t read_be32(const uint8_t *data);
uint32_t trace_crc32(const uint8_t *data, size_t length);
int load_file(const char *path, uint8_t **data, size_t *size);

int trace_runtime_init(trace_runtime *runtime, uint16_t session_count);
int trace_open(trace_runtime *runtime,
               uint16_t session_id,
               uint16_t context_size);
int trace_checkpoint_session(trace_runtime *runtime,
                             uint16_t session_id,
                             uint16_t token_id);
int trace_resume(trace_runtime *runtime,
                 uint16_t destination_session,
                 uint16_t token_id);
int trace_close(trace_runtime *runtime, uint16_t session_id);
int trace_all_sessions_closed(const trace_runtime *runtime);
void trace_runtime_destroy(trace_runtime *runtime);

int replay_minitrace_vulnerable(const uint8_t *data, size_t size);

#endif
