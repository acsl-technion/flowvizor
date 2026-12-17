/// File: Main Header
///
// Copyright (C) Microsoft Corporation
// SPDX-License-Identifier: MIT

#ifndef X86_EXECUTOR
#define X86_EXECUTOR

#include <asm/traps.h>
#include <linux/types.h>
#include <linux/version.h>

typedef enum {
    PRIME_PROBE,
    PARTIAL_PRIME_PROBE,
    FAST_PRIME_PROBE,
    FAST_PARTIAL_PRIME_PROBE,
    FLUSH_RELOAD,
    FLUSH_RELOAD_PADDED,
    EVICT_RELOAD,
    TSC,
} measurement_mode_e;

#define EXECUTOR_DEBUG 0

// Executor Configuration Interface
extern bool quick_and_dirty_mode;
extern measurement_mode_e measurement_mode;
#define MEASUREMENT_MODE_DEFAULT PRIME_PROBE
extern long uarch_reset_rounds;
#define UARCH_RESET_ROUNDS_DEFAULT 1
extern bool enable_ssbp_patch;
#define SSBP_PATCH_DEFAULT true
extern bool enable_prefetchers;
#define PREFETCHER_DEFAULT false
extern char pre_run_flush;
#define PRE_RUN_FLUSH_DEFAULT 1
extern bool enable_hpa_gpa_collisions;
#define HPA_GPA_COLLISIONS_DEFAULT false
extern bool enable_mpx; // MPX - unused on AMD
#define MPX_DEFAULT false
extern bool dbg_gpr_mode;
#define DBG_GPR_MODE_DEFAULT false
extern bool mwait_reset_mode;
#define MWAIT_RESET_MODE_DEFAULT false
extern bool reset_on_start_of_round_mode;
#define RESET_ON_START_OF_ROUND_MODE_DEFAULT true
extern int experiment_round_length; // number of distinct inputs in a round [inp0, inp1, ..., inpN, inp0, inp1, ..., inpN, ...]
#define EXPERIMENT_ROUND_LENGTH_DEFAULT 1
extern bool middle_reset; // if middle reset is enabled
#define MIDDLE_RESET_DEFAULT false
extern int64_t mwait_reset_length;
#define MWAIT_RESET_LENGTH_DEFAULT 700000
extern bool enforce_cbp_seperation;
#define ENFORCE_CBP_SEPERATION_DEFAULT false

// Linux Kernel compatibility
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 4, 0)
#include <linux/kallsyms.h>
extern int (*set_memory_x)(unsigned long, int);
extern int (*set_memory_nx)(unsigned long, int);
#else
#include <linux/set_memory.h>
#endif

// CPU features
extern struct cpuinfo_x86 *cpuinfo;  // cached result of cpu_data for CPU 0

#endif // X86_EXECUTOR
