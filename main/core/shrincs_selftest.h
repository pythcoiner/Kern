#ifndef SHRINCS_SELFTEST_H
#define SHRINCS_SELFTEST_H

#include "sdkconfig.h"

#ifdef CONFIG_KERN_SHRINCS_SELFTEST
/*
 * Check SHRINCS key generation, signing and verification against known
 * answers, then time each. Prints to the console; development builds only.
 */
void shrincs_selftest(void);
#endif

#endif /* SHRINCS_SELFTEST_H */
