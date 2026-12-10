#pragma once

// Coges MyKey (ST25TB / SRIX4K) credit engine.
//
// Faithful C port of the MIKAI algorithm (Lilz, mykey.c). All block values in
// this module use the "mikai" 32-bit convention: for a wire/dump block
// "b0 b1 b2 b3", the uint32 is (b0<<24 | b1<<16 | b2<<8 | b3).
//
// NOTE: Flipper's St25tbData stores blocks little-endian (b0 = LSB), so the
// caller must byte-swap (__builtin_bswap32) each block on the way in and out.

#include <stdint.h>
#include <stdbool.h>

// Relevant SRIX4K block indices (mikai numbering)
#define COGES_B_LOCK    0x05
#define COGES_B_OTP     0x06
#define COGES_B_KEYID   0x07
#define COGES_B_OPCTR   0x12   // operation counter (redundant pair with 0x16)
#define COGES_B_OPCTR2  0x16   // redundant copy of the operation counter
#define COGES_B_VEND_A  0x18
#define COGES_B_VEND_B  0x19
#define COGES_B_CRED_A  0x21
#define COGES_B_PREV_A  0x23
#define COGES_B_CRED_B  0x25
#define COGES_B_PREV_B  0x27
#define COGES_B_HIST0   0x34
#define COGES_B_TXPTR   0x3C

#define COGES_BLOCK_COUNT 0x80   // full SRIX4K: blocks 0x00..0x7F

typedef struct {
    uint32_t blocks[COGES_BLOCK_COUNT]; // mikai-order block values
    uint64_t uid;                       // full 64-bit UID (big-endian of printed bytes)
    uint32_t key;                       // computed encryption key
} CogesKey;

typedef enum {
    CogesOk = 0,
    CogesErrLocked,       // lock id protection
    CogesErrReset,        // not associated with a vendor
    CogesErrNoVendor,     // OTP == 0
} CogesResult;

// Initialise from blocks[] (mikai order) + uid; computes the encryption key.
void coges_init(CogesKey* k, const uint32_t blocks[COGES_BLOCK_COUNT], uint64_t uid);

// Current / previous credit in cents.
uint16_t coges_current_credit(const CogesKey* k);
uint16_t coges_previous_credit(const CogesKey* k);

bool coges_is_reset(const CogesKey* k);
bool coges_check_lock_id(const CogesKey* k);

// Set the credit to exactly `cents` (resets history, then charges).
// Returns CogesOk and mutates k->blocks[] on success.
CogesResult coges_set_cents(CogesKey* k, uint16_t cents, uint8_t day, uint8_t month, uint8_t year);

// Add `cents` to the current credit (appends to history, does NOT clear it).
// Returns CogesOk and mutates k->blocks[] on success.
CogesResult coges_add_cents(CogesKey* k, uint16_t cents, uint8_t day, uint8_t month, uint8_t year);

// Factory-reset all user blocks (0x10..0x7F) to default values.
// DESTRUCTIVE: wipes vendor, key and transaction history. Requires KEYID
// (block 7) and production date (block 8) to be valid.
void coges_reset(CogesKey* k);

// Set generic vendor blocks (0x18/0x19) so the card is no longer in reset state.
// Must be called after coges_reset; recomputes the encryption key.
void coges_set_generic_vendor(CogesKey* k);
