/*
 * GPSD Fuzzing Harness - C Shim
 *
 * This provides a thin wrapper around GPSD's internal functions to enable
 * fuzzing of the full packet processing pipeline:
 *   packet_get1() -> packet_parse() -> driver dispatch (parse_packet)
 *
 * The harness uses direct buffer injection: fuzz data is memcpy'd into the
 * lexer's inbuffer, bypassing pipe I/O entirely. packet_get1() reads from
 * an empty non-blocking pipe (EAGAIN), sees buffered data, and proceeds
 * to packet_parse() -> driver dispatch.
 */

// Include the GPSD config header which defines all necessary macros
#include "gpsd_config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/types.h>

#include "gpsd.h"

// Global state for the harness
static struct gps_context_t fuzz_context;
static struct gps_device_t *fuzz_session = NULL;  // Heap-allocated for ASan detection
static int pipe_fds[2] = {-1, -1};  // [0] = read, [1] = write
static int harness_initialized = 0;

// Forward declaration of gpsd_drivers (defined in drivers.c)
extern const struct gps_type_t **gpsd_drivers;

/*
 * Initialize the fuzzing harness.
 * Creates a pipe and sets up the GPSD context and session.
 * Returns 0 on success, -1 on failure.
 */
int fuzz_harness_init(void)
{
    if (harness_initialized) {
        return 0;  // Already initialized
    }

    // Create pipe for feeding fuzz data
    if (pipe(pipe_fds) < 0) {
        return -1;
    }

    // Set read end to non-blocking (required by packet_get1)
    int flags = fcntl(pipe_fds[0], F_GETFL, 0);
    if (flags < 0 || fcntl(pipe_fds[0], F_SETFL, flags | O_NONBLOCK) < 0) {
        close(pipe_fds[0]);
        close(pipe_fds[1]);
        return -1;
    }

    // Initialize context
    gps_context_init(&fuzz_context, "fuzzer");
    fuzz_context.errout.debug = 0;  // Disable debug output for speed

    // Allocate session on heap so ASan can detect overflows
    fuzz_session = (struct gps_device_t *)malloc(sizeof(struct gps_device_t));
    if (fuzz_session == NULL) {
        close(pipe_fds[0]);
        close(pipe_fds[1]);
        return -1;
    }

    // Initialize session
    gpsd_init(fuzz_session, &fuzz_context, "/dev/fuzz");

    // Point session's fd to our pipe's read end
    fuzz_session->gpsdata.gps_fd = pipe_fds[0];

    // Set source type to avoid TTY-specific code paths
    fuzz_session->sourcetype = SOURCE_PIPE;

    // Initialize the lexer
    lexer_init(&fuzz_session->lexer, &fuzz_context.errout);

    harness_initialized = 1;
    return 0;
}

/*
 * Reset the session state between fuzz iterations.
 * Clears buffers and resets the lexer state machine.
 * No pipe drain needed — we inject directly into inbuffer.
 */
void fuzz_harness_reset(void)
{
    // Clear the lexer state (sets inbuflen=0, inbufptr=inbuffer, state=GROUND)
    packet_reset(&fuzz_session->lexer);

    // Reset session state that might affect parsing
    fuzz_session->device_type = NULL;
    fuzz_session->last_controller = NULL;
    fuzz_session->driver_index = 0;
    fuzz_session->drivers_identified = 0;
    fuzz_session->cfg_stage = 0;
    fuzz_session->cfg_step = 0;
    fuzz_session->badcount = 0;
    fuzz_session->observed = 0;
}

/*
 * Run one fuzz iteration.
 * Injects fuzz data directly into the lexer's inbuffer via memcpy,
 * then calls gpsd_poll() which triggers:
 *   packet_get1() -> read() returns EAGAIN (empty pipe) -> sees buffered
 *   data -> packet_parse() -> driver dispatch -> parse_packet()
 *
 * Caller guarantees: data != NULL, len > 0, harness already initialized.
 */
unsigned long long fuzz_harness_run(const unsigned char *data, size_t len)
{
    // Reset lexer and session state
    fuzz_harness_reset();

    // Direct buffer injection: bypass pipe write/read syscalls entirely.
    // memcpy into inbuffer, set inbuflen. When packet_get1() does read()
    // on the empty non-blocking pipe, it gets EAGAIN (recvd=0), but
    // packet_buffered_input() returns len > 0, so it proceeds to
    // packet_parse() with our data.
    struct gps_lexer_t *lexer = &fuzz_session->lexer;
    size_t copy_len = len < sizeof(lexer->inbuffer) ? len : sizeof(lexer->inbuffer);
    memcpy(lexer->inbuffer, data, copy_len);
    lexer->inbuflen = copy_len;
    lexer->inbufptr = lexer->inbuffer;

    gps_mask_t result = gpsd_poll(fuzz_session);

    return (unsigned long long)result;
}

/*
 * Cleanup the fuzzing harness.
 */
void fuzz_harness_cleanup(void)
{
    if (!harness_initialized) {
        return;
    }

    if (pipe_fds[0] >= 0) {
        close(pipe_fds[0]);
        pipe_fds[0] = -1;
    }
    if (pipe_fds[1] >= 0) {
        close(pipe_fds[1]);
        pipe_fds[1] = -1;
    }

    harness_initialized = 0;
}

/*
 * Get the last packet type detected.
 * Useful for coverage analysis.
 */
int fuzz_harness_get_packet_type(void)
{
    return fuzz_session->lexer.type;
}

/*
 * Get the driver name if one was selected.
 */
const char* fuzz_harness_get_driver_name(void)
{
    if (fuzz_session->device_type != NULL) {
        return fuzz_session->device_type->type_name;
    }
    return NULL;
}
