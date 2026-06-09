/*
 * GPSD Fuzzing Harness - Header
 */

#ifndef FUZZ_HARNESS_H
#define FUZZ_HARNESS_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Initialize the fuzzing harness.
 * Returns 0 on success, -1 on failure.
 */
int fuzz_harness_init(void);

/*
 * Reset the session state between fuzz iterations.
 */
void fuzz_harness_reset(void);

/*
 * Run one fuzz iteration.
 * Returns the result of gpsd_poll() (gps_mask_t flags).
 */
unsigned long long fuzz_harness_run(const unsigned char *data, size_t len);

/*
 * Cleanup the fuzzing harness.
 */
void fuzz_harness_cleanup(void);

/*
 * Get the last packet type detected.
 */
int fuzz_harness_get_packet_type(void);

/*
 * Get the driver name if one was selected.
 */
const char* fuzz_harness_get_driver_name(void);

#ifdef __cplusplus
}
#endif

#endif /* FUZZ_HARNESS_H */
