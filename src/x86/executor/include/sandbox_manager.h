/// File: Header for sandbox management
///
// Copyright (C) Microsoft Corporation
// SPDX-License-Identifier: MIT

#ifndef _SANDBOX_MANAGER_H_
#define _SANDBOX_MANAGER_H_

#include <linux/types.h>

#include "hardware_desc.h" // L1D_ASSOCIATIVITY
#include "measurement.h"   // measurement_t

// =================================================================================================
// Sandbox data layout
// =================================================================================================
#define L1D_PRIMING_AREA_SIZE (L1D_ASSOCIATIVITY * 4096)

// layout of actor_data_t
#define MACRO_STACK_SIZE   64
#define UNDERFLOW_PAD_SIZE (4096 - MACRO_STACK_SIZE)
#define MAIN_AREA_SIZE     4096
#define FAULTY_AREA_SIZE   4096
#define STACK_AREA_SIZE    4096
#define DISPATCH_TABLE_SIZE 4096
#define REG_INIT_AREA_SIZE 320 // 8 64-bit GPRs + 8 256-bit YMMs
#define OVERFLOW_PAD_SIZE  (4096 - REG_INIT_AREA_SIZE)

// offsets w.r.t. the base of util_t (r15 will be initialized to point there)
#define L1D_PRIMING_OFFSET 0
#define STORED_RSP_OFFSET  (L1D_PRIMING_AREA_SIZE)
#define MEASUREMENT_OFFSET (STORED_RSP_OFFSET + 8)
#define NESTED_FAULT_OFFSET (MEASUREMENT_OFFSET +56) // sizeof(measurement_t))
#define MONITORED_VAR_OFFSET (NESTED_FAULT_OFFSET + 16)//nested + space
// offset of util_t w.r.t. the base of main_area of the main actor
#define UTIL_REL_TO_MAIN (L1D_PRIMING_AREA_SIZE + 4096 + UNDERFLOW_PAD_SIZE + MACRO_STACK_SIZE)

// offsets w.r.t. the base of main_area of the current actor (r14 will contain the base)
#define MACRO_STACK_TOP_OFFSET (UNDERFLOW_PAD_SIZE)
#define MAIN_AREA_OFFSET       0
#define FAULTY_AREA_OFFSET     (MAIN_AREA_SIZE) //Highest ADDRESS of stack
#define STACK_AREA_OFFSET      (FAULTY_AREA_OFFSET + FAULTY_AREA_SIZE) //LOWEST ADDRESS of stack
#define DISPATCH_TABLE_OFFSET (STACK_AREA_OFFSET + STACK_AREA_SIZE)
#define REG_INIT_OFFSET        (DISPATCH_TABLE_OFFSET + DISPATCH_TABLE_SIZE)
#define OVERFLOW_PAD_OFFSET    (REG_INIT_OFFSET + REG_INIT_AREA_SIZE)
#define LOCAL_RSP_OFFSET       (STACK_AREA_OFFSET + STACK_AREA_SIZE - 8) //NOTE: here rsp is set (from highest of STACK_AREA_OFFSET -8)

// area page IDs
#define MAIN_PAGE_ID (MACRO_STACK_SIZE + UNDERFLOW_PAD_SIZE) / PAGE_SIZE
#define FAULTY_PAGE_ID (MACRO_STACK_SIZE + UNDERFLOW_PAD_SIZE + MAIN_AREA_SIZE+STACK_AREA_SIZE) / PAGE_SIZE

/// @brief Utility data structure used by various primitives in the test case.
///        Must be allocated strictly before the main actor data as its code accesses
///        fields of util_t by using constant offsets from the base of its main_area.
typedef struct {
    uint8_t l1d_priming_area[L1D_PRIMING_AREA_SIZE];//equal to 0
    uint64_t stored_rsp;  //8            // stores the stack pointer before calling the test case
    measurement_t latest_measurement; // measurement results //56
    uint64_t nested_fault; //8
    uint64_t space; //unused //8
    uint64_t monitored_var;  //8           // non-zero if a fault occurs during a fault handler
    uint8_t unused[4096 - 32 - sizeof(measurement_t)]; //NOTE: changed from 16 to 32
} __attribute__((packed)) util_t;

/// @brief Data structure representing the memory accessible by the actor's code
typedef struct {
    uint8_t macro_stack[MACRO_STACK_SIZE];     // stack for storing registers when calling macros
    uint8_t underflow_pad[UNDERFLOW_PAD_SIZE]; // zero-initialized region for accidental underflows
    uint8_t main_area[MAIN_AREA_SIZE];         // first input page; does not cause faults
    uint8_t faulty_area[FAULTY_AREA_SIZE];     // second input page; causes a (configurable) fault
    uint8_t stack_area[STACK_AREA_SIZE];        // page used for stack
    uint8_t dispatch_table[DISPATCH_TABLE_SIZE];    // page used for the dispatch table
    uint8_t reg_init_area[REG_INIT_AREA_SIZE]; // region for initializing registers
    uint8_t overflow_pad[OVERFLOW_PAD_SIZE];   // zero-initialized region for accidental overflows
} __attribute__((packed)) actor_data_t;

// =================================================================================================
// Sandbox code layout
// =================================================================================================
#define MAX_EXPANDED_SECTION_SIZE (0x1000 * 2)
#define MAX_EXPANDED_MACROS_SIZE  (0x1000)
    
typedef struct {
    uint8_t section[MAX_EXPANDED_SECTION_SIZE];
    uint8_t macros[MAX_EXPANDED_MACROS_SIZE];
} __attribute__((packed)) actor_code_t;

// =================================================================================================
// sandbox_t
// =================================================================================================
typedef struct {
    actor_data_t *data;
    actor_code_t *code;
    util_t *util;
} sandbox_t;

#define N_UTIL_PAGES (sizeof(util_t) / PAGE_SIZE)
#define N_DATA_PAGES_PER_ACTOR (sizeof(actor_data_t) / PAGE_SIZE)
#define N_CODE_PAGES_PER_ACTOR (sizeof(actor_code_t) / PAGE_SIZE)

extern sandbox_t *sandbox;

int get_sandbox_size_pages(void);

int set_sandbox_page_tables(void);
void restore_orig_sandbox_page_tables(void);

void set_faulty_page_permissions(void);
void restore_faulty_page_permissions(void);

int allocate_sandbox(void);
int init_sandbox_manager(void);
void free_sandbox_manager(void);

#endif // _SANDBOX_MANAGER_H_
