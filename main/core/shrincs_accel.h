/*
 * SHRINCS hashing on the P4 SHA accelerator.
 *
 * A SHRINCS key generation is about 426,000 SHA-256 compressions, a stateful
 * signature about 133,000 and a stateless one about 1.7 million. In software
 * each takes about 16 us on the P4; the accelerator, held across many of them
 * with its state reloaded per block, takes about 3 us.
 *
 * Between shrincs_accel_begin() and shrincs_accel_end() every SHRINCS
 * compression runs on the accelerator. Nothing else may hash, encrypt or call
 * PSA or mbedTLS in between: they take the crypto lock the accelerator holds,
 * which is not recursive. Without CONFIG_KERN_SHRINCS_HW_SHA, as on the host
 * and in the simulator, both are no-ops and SHRINCS hashes in software.
 */

#ifndef SHRINCS_ACCEL_H
#define SHRINCS_ACCEL_H

#if defined(__has_include)
#if __has_include("sdkconfig.h")
#include "sdkconfig.h"
#endif
#endif

#ifdef CONFIG_KERN_SHRINCS_HW_SHA
/* Checks the accelerator against a known answer, then routes SHRINCS
 * compressions to it; on a wrong answer SHRINCS keeps hashing in software. */
void shrincs_accel_begin(void);
/* Routes SHRINCS compressions back to software and lets the accelerator go */
void shrincs_accel_end(void);
#else
static inline void shrincs_accel_begin(void) {}
static inline void shrincs_accel_end(void) {}
#endif

#endif /* SHRINCS_ACCEL_H */
