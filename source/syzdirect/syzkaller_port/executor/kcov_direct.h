// SyzDirect / SyzXArch KCOV Shared Memory Extension for Modern Syzkaller Executor
//
// Shared layout with patches/kcov-mainline.patch (kernel/kcov.c):
//   [0 .. SYZDIRECT_DIST_SLOTS-1] : uint32 dist_area[300]
//        dist_area[0]          = min basic-block distance to target (reset to 0xFFFFFFFF)
//        dist_area[1..299]     = hit counts for kcov_mark_block(xidx)
//   [obs_header + obs_events]  : reserved fixed-size observation ring buffer
//        obs_count (uint32)    = number of boundary observation events recorded in this call
//        obs_dropped (uint32)  = overflow counter
//        obs_events[64]        = kcov_obs_event entries (24 bytes each, 1536 bytes total)
//   [PC coverage area]         : standard KCOV PC buffer starting right after the header
//
// Total header size in bytes:
//   dist_area : 300 * 4 = 1200 bytes
//   obs_area  : 8 + 64 * 24 = 1544 bytes
//   Total     : 2744 bytes = 343 * sizeof(uint64) -> aligned to 344 * 8 = 2752 bytes!
//
// Note: Because 2752 is a multiple of 8 bytes (and 16 bytes), the standard KCOV PC area
// (`unsigned long area[0]` = PC count, followed by PCs) remains naturally 64-bit aligned
// on x86_64, arm64, and riscv64.

#ifndef SYZDIRECT_KCOV_DIRECT_H
#define SYZDIRECT_KCOV_DIRECT_H

#include <stdint.h>
#include <stddef.h>

static constexpr uint32_t kSyzDirectDistSlots = 300;
static constexpr uint32_t kSyzDirectMaxObsEvents = 64;
static constexpr uint32_t kSyzDirectInvalidDist = 0xFFFFFFFFu;

struct syzdirect_obs_event_t {
	uint32_t obs_id;
	uint16_t phase;
	uint16_t flags;
	uint64_t val;
	uint64_t aux;
};

struct syzdirect_kcov_header_t {
	uint32_t dist_area[kSyzDirectDistSlots]; // 1200 bytes
	uint32_t obs_count;                      // 4 bytes
	uint32_t obs_dropped;                    // 4 bytes
	syzdirect_obs_event_t obs_events[kSyzDirectMaxObsEvents]; // 1536 bytes
	uint64_t _pad_align8;                    // 8 bytes -> total 2752 bytes (344 * 8)
};

static_assert(sizeof(syzdirect_obs_event_t) == 24, "obs_event layout mismatch");
static_assert(sizeof(syzdirect_kcov_header_t) == 2752, "kcov header layout mismatch");
static_assert(sizeof(syzdirect_kcov_header_t) % 8 == 0, "kcov header must be 8-byte aligned");

static constexpr size_t kSyzDirectHeaderBytes = sizeof(syzdirect_kcov_header_t);
static constexpr size_t kSyzDirectHeaderWords64 = kSyzDirectHeaderBytes / sizeof(uint64_t);

static inline syzdirect_kcov_header_t* syzdirect_kcov_header(void* mmap_base)
{
	return reinterpret_cast<syzdirect_kcov_header_t*>(mmap_base);
}

static inline void* syzdirect_kcov_pc_area(void* mmap_base)
{
	return reinterpret_cast<char*>(mmap_base) + kSyzDirectHeaderBytes;
}

static inline void syzdirect_kcov_reset(void* mmap_base)
{
	syzdirect_kcov_header_t* hdr = syzdirect_kcov_header(mmap_base);
	hdr->dist_area[0] = kSyzDirectInvalidDist;
	for (uint32_t i = 1; i < kSyzDirectDistSlots; i++)
		hdr->dist_area[i] = 0;
	hdr->obs_count = 0;
	hdr->obs_dropped = 0;
}

#endif // SYZDIRECT_KCOV_DIRECT_H
