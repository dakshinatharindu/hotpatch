/* Minimal filter-hotpatch ABI for the by-hand E3 experiment (T1.2).
 *
 * Mirrors the contract RapidPatch/AutoPatch use for their eBPF filters
 * (third_party/RapidPatch/Toolchain/test-files/patches/ebpf_helper.h):
 * a filter returns a 64-bit word = (op << 32) | ret_code, where op is
 *   PASS     (0) -> let the original function run,
 *   DROP     (1) -> skip the original, return ret_code to the caller,
 *   REDIRECT (2) -> jump elsewhere (not used by the seed filters).
 *
 * In the real system the filter runs at a trampoline and reads the live
 * values from the stack frame (r0, r1, ... under AAPCS). On the host we
 * pass those live values as ordinary C arguments and read a copy of the
 * input buffer, so the filter never mutates the state the original uses.
 */
#ifndef FILTER_ABI_H
#define FILTER_ABI_H

#include <stdint.h>

enum { FILTER_PASS = 0, FILTER_DROP = 1, FILTER_REDIRECT = 2 };

static inline uint64_t set_return(uint32_t op, uint32_t ret_code)
{
	return ((uint64_t)op << 32) | (uint32_t)ret_code;
}

static inline uint32_t filter_op(uint64_t r)   { return (uint32_t)(r >> 32); }
static inline int32_t  filter_rc(uint64_t r)   { return (int32_t)(r & 0xffffffffu); }

#endif /* FILTER_ABI_H */
