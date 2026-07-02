#include "minitrace.h"

#include <stdio.h>
#include <stdlib.h>

int trace_runtime_init(trace_runtime *runtime, uint16_t session_count) {
    runtime->sessions = calloc(session_count, sizeof(*runtime->sessions));
    if (runtime->sessions == NULL) {
        return 1;
    }
    runtime->session_count = session_count;
    return 0;
}

int trace_open(trace_runtime *runtime,
               uint16_t session_id,
               uint16_t context_size) {
    trace_session *session;

    if (session_id >= runtime->session_count ||
        context_size < 8U ||
        context_size > 64U) {
        return 1;
    }
    session = &runtime->sessions[session_id];
    if (session->active) {
        return 1;
    }
    session->context = malloc(context_size);
    if (session->context == NULL) {
        return 1;
    }
    session->context_size = context_size;
    session->active = 1;
    session->owns_context = 1;
    return 0;
}

int trace_checkpoint_session(trace_runtime *runtime,
                             uint16_t session_id,
                             uint16_t token_id) {
    trace_session *session;
    trace_checkpoint *checkpoint;

    if (session_id >= runtime->session_count ||
        token_id >= MTRACE_MAX_CHECKPOINTS) {
        return 1;
    }
    session = &runtime->sessions[session_id];
    checkpoint = &runtime->checkpoints[token_id];
    if (!session->active || checkpoint->valid) {
        return 1;
    }
    checkpoint->context = session->context;
    checkpoint->context_size = session->context_size;
    checkpoint->valid = 1;
    checkpoint->transferable_owner = 0;
    return 0;
}

int trace_resume(trace_runtime *runtime,
                 uint16_t destination_session,
                 uint16_t token_id) {
    trace_session *destination;
    trace_checkpoint *checkpoint;

    if (destination_session >= runtime->session_count ||
        token_id >= MTRACE_MAX_CHECKPOINTS) {
        return 1;
    }
    destination = &runtime->sessions[destination_session];
    checkpoint = &runtime->checkpoints[token_id];
    if (destination->active || !checkpoint->valid) {
        return 1;
    }
    destination->context = checkpoint->context;
    destination->context_size = checkpoint->context_size;
    destination->active = 1;
    destination->owns_context = 0;
    return 0;
}

int trace_close(trace_runtime *runtime, uint16_t session_id) {
    trace_session *session;
    uint8_t *released;
    uint16_t index;

    if (session_id >= runtime->session_count) {
        return 1;
    }
    session = &runtime->sessions[session_id];
    if (!session->active) {
        fprintf(stderr, "close targets invalidated resumed session\n");
        return 1;
    }
    released = session->context;
    if (!session->owns_context) {
        session->context = NULL;
        session->context_size = 0;
        session->active = 0;
        return 0;
    }

    for (index = 0; index < runtime->session_count; index++) {
        if (runtime->sessions[index].context == released) {
            runtime->sessions[index].context = NULL;
            runtime->sessions[index].context_size = 0;
            runtime->sessions[index].active = 0;
            runtime->sessions[index].owns_context = 0;
        }
    }
    for (index = 0; index < MTRACE_MAX_CHECKPOINTS; index++) {
        if (runtime->checkpoints[index].context == released) {
            runtime->checkpoints[index].context = NULL;
            runtime->checkpoints[index].context_size = 0;
            runtime->checkpoints[index].valid = 0;
            runtime->checkpoints[index].transferable_owner = 0;
        }
    }
    free(released);
    return 0;
}

int trace_all_sessions_closed(const trace_runtime *runtime) {
    uint16_t index;

    for (index = 0; index < runtime->session_count; index++) {
        if (runtime->sessions[index].active) {
            return 0;
        }
    }
    return 1;
}

void trace_runtime_destroy(trace_runtime *runtime) {
    free(runtime->sessions);
    runtime->sessions = NULL;
    runtime->session_count = 0;
}
