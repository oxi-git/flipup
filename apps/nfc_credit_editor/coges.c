#include "coges.h"

// ─── Crypto primitives (port of mykey.c) ─────────────────────────────────────

// encodeDecodeBlock: self-inverse 32-bit XOR permutation.
static void enc(uint32_t* block) {
    uint32_t b = *block;
    b ^= (b & 0x00C00000) << 6 | (b & 0x0000C000) << 12 | (b & 0x000000C0) << 18 |
         (b & 0x000C0000) >> 6 | (b & 0x00030000) >> 12 | (b & 0x00000300) >> 6;
    b ^= (b & 0x30000000) >> 6 | (b & 0x0C000000) >> 12 | (b & 0x03000000) >> 18 |
         (b & 0x00003000) << 6 | (b & 0x00000030) << 12 | (b & 0x0000000C) << 6;
    b ^= (b & 0x00C00000) << 6 | (b & 0x0000C000) << 12 | (b & 0x000000C0) << 18 |
         (b & 0x000C0000) >> 6 | (b & 0x00030000) >> 12 | (b & 0x00000300) >> 6;
    *block = b;
}

// calculateBlockChecksum: checksum over the 6 low nibbles, stored in top byte.
static void block_checksum(uint32_t* block, uint8_t block_num) {
    uint8_t checksum = 0xFF - block_num - (*block & 0x0F) - (*block >> 4 & 0x0F) -
                       (*block >> 8 & 0x0F) - (*block >> 12 & 0x0F) - (*block >> 16 & 0x0F) -
                       (*block >> 20 & 0x0F);
    *block &= 0x00FFFFFF;
    *block |= (uint32_t)checksum << 24;
}

// ─── Key / credit ────────────────────────────────────────────────────────────

void coges_init(CogesKey* k, const uint32_t blocks[COGES_BLOCK_COUNT], uint64_t uid) {
    for(int i = 0; i < COGES_BLOCK_COUNT; i++) k->blocks[i] = blocks[i];
    k->uid = uid;

    // OTP: FULL byteswap of block 6, then two's-complement negate. (mikai's
    // source drops parens so C precedence swaps only the outer bytes; the value
    // that actually validates the credit-block checksum is a full byteswap.)
    uint32_t b6 = k->blocks[COGES_B_OTP];
    uint32_t rev = __builtin_bswap32(b6);
    uint32_t otp = ~rev + 1;

    // Vendor: from decoded blocks 0x18/0x19 (decode, read, re-encode to restore).
    uint32_t v18 = k->blocks[COGES_B_VEND_A];
    uint32_t v19 = k->blocks[COGES_B_VEND_B];
    enc(&v18);
    enc(&v19);
    uint32_t vendor = ((v18 << 16) | (v19 & 0x0000FFFF)) + 1;

    // key = UID * VENDOR * OTP (mod 2^32). Only low 32 bits of UID matter.
    uint32_t uid_low = (uint32_t)k->uid;
    k->key = uid_low * vendor * otp;
}

uint16_t coges_current_credit(const CogesKey* k) {
    uint32_t c = k->blocks[COGES_B_CRED_A] ^ k->key;
    enc(&c);
    return (uint16_t)c;
}

uint16_t coges_previous_credit(const CogesKey* k) {
    uint32_t c = k->blocks[COGES_B_PREV_A];
    enc(&c);
    return (uint16_t)c;
}

bool coges_is_reset(const CogesKey* k) {
    return k->blocks[COGES_B_VEND_A] == 0x8FCD0F48 && k->blocks[COGES_B_VEND_B] == 0xC0820007;
}

bool coges_check_lock_id(const CogesKey* k) {
    uint32_t cc = k->blocks[COGES_B_CRED_A] ^ k->key;
    enc(&cc);
    uint8_t checksum = cc >> 24;
    uint32_t recalced = cc;
    block_checksum(&recalced, COGES_B_CRED_A);
    return (k->blocks[COGES_B_LOCK] & 0xFF) == 0x7F && checksum != (recalced >> 24);
}

static uint8_t tx_offset(const CogesKey* k) {
    uint32_t b3c = k->blocks[COGES_B_TXPTR];
    if(b3c == 0xFFFFFFFF) return 0x07;
    uint32_t cur = b3c ^ (k->blocks[COGES_B_KEYID] & 0x00FFFFFF);
    enc(&cur);
    if((cur & 0xFF) > 0x07) return 0x07; // replicate original precedence quirk
    return (uint8_t)(cur >> 16);         // original returns uint8_t (truncated)
}

// Port of MyKeyAddCents. Assumes checks already passed.
// Appends one or more entries to the circular history buffer (0x34-0x3B).
static void add_cents(CogesKey* k, uint16_t cents, uint8_t day, uint8_t month, uint8_t year) {
    uint16_t actual = coges_current_credit(k);
    uint16_t prev = actual;
    uint8_t current = tx_offset(k);

    do {
        prev = actual;
        if(cents / 200 > 0) {
            cents -= 200;
            actual += 200;
        } else if(cents / 100 > 0) {
            cents -= 100;
            actual += 100;
        } else if(cents / 50 > 0) {
            cents -= 50;
            actual += 50;
        } else if(cents / 20 > 0) {
            cents -= 20;
            actual += 20;
        } else if(cents / 10 > 0) {
            cents -= 10;
            actual += 10;
        } else if(cents / 5 > 0) {
            cents -= 5;
            actual += 5;
        } else {
            actual += cents;
            cents = 0;
        }
        current = (current == 7) ? 0 : current + 1;
        k->blocks[COGES_B_HIST0 + current] =
            (uint32_t)day << 27 | (uint32_t)month << 23 | (uint32_t)year << 16 | actual;
    } while(cents > 0);

    // 0x21 / 0x25 (current, encrypted with key)
    uint8_t cred_blocks[2] = {COGES_B_CRED_A, COGES_B_CRED_B};
    for(int i = 0; i < 2; i++) {
        uint32_t v = actual;
        block_checksum(&v, cred_blocks[i]);
        enc(&v);
        v ^= k->key;
        k->blocks[cred_blocks[i]] = v;
    }
    // 0x23 / 0x27 (previous, checksum + encode only)
    uint8_t prev_blocks[2] = {COGES_B_PREV_A, COGES_B_PREV_B};
    for(int i = 0; i < 2; i++) {
        uint32_t v = prev;
        block_checksum(&v, prev_blocks[i]);
        enc(&v);
        k->blocks[prev_blocks[i]] = v;
    }
    // 0x3C transaction pointer
    uint32_t p = (uint32_t)current << 16;
    block_checksum(&p, COGES_B_TXPTR);
    enc(&p);
    p ^= k->blocks[COGES_B_KEYID] & 0x00FFFFFF;
    k->blocks[COGES_B_TXPTR] = p;

    // Operation counter: we do NOT advance it (mikai doesn't; lupettohf does but
    // leaves an invalid checksum and desyncs it from its pair — a bug). We only
    // NORMALIZE block 0x12 to equal its redundant, never-written pair 0x16 (with a
    // valid 0x12 checksum). This is a no-op on healthy cards (0x12 already == 0x16)
    // and repairs cards left inconsistent by an earlier buggy build.
    uint32_t opcount = k->blocks[COGES_B_OPCTR2] & 0x00FFFFFF;
    k->blocks[COGES_B_OPCTR] = opcount;
    block_checksum(&k->blocks[COGES_B_OPCTR], COGES_B_OPCTR);
}

CogesResult coges_set_cents(CogesKey* k, uint16_t cents, uint8_t day, uint8_t month, uint8_t year) {
    if(coges_check_lock_id(k)) return CogesErrLocked;
    if(coges_is_reset(k)) return CogesErrReset;
    if(k->blocks[COGES_B_OTP] == 0) return CogesErrNoVendor;

    // Reset current credit block and transaction history (0x34..0x3C).
    uint32_t z = 0;
    block_checksum(&z, COGES_B_CRED_A);
    enc(&z);
    z ^= k->key;
    k->blocks[COGES_B_CRED_A] = z;
    for(int i = COGES_B_HIST0; i <= COGES_B_TXPTR; i++) k->blocks[i] = 0xFFFFFFFF;

    add_cents(k, cents, day, month, year);
    return CogesOk;
}

CogesResult coges_add_cents(CogesKey* k, uint16_t cents, uint8_t day, uint8_t month, uint8_t year) {
    if(coges_check_lock_id(k)) return CogesErrLocked;
    if(coges_is_reset(k)) return CogesErrReset;
    if(k->blocks[COGES_B_OTP] == 0) return CogesErrNoVendor;
    if(cents == 0) return CogesOk; // nothing to add

    // Append to existing history (do NOT clear).
    add_cents(k, cents, day, month, year);
    return CogesOk;
}

// ─── Factory reset (port of mykey_reset) ─────────────────────────────────────

// Days between 1/1/1995 and a given date (matches reference).
static uint32_t days_diff(uint8_t day, uint8_t month, uint16_t year) {
    if(month < 3) {
        year--;
        month += 12;
    }
    return year * 365 + year / 4 - year / 100 + year / 400 + (month * 153 + 3) / 5 + day - 728692;
}

// Decode BCD production date from block 0x08 (matches reference exactly).
static void decode_prod_date(uint32_t b08, uint8_t* pd, uint8_t* pm, uint16_t* py) {
    *pd = (b08 >> 28 & 0x0F) * 10 + (b08 >> 24 & 0x0F);
    *pm = (b08 >> 20 & 0x0F) * 10 + (b08 >> 16 & 0x0F);
    *py = (b08 & 0x0F) * 1000 + (b08 >> 4 & 0x0F) * 100 + (b08 >> 12 & 0x0F) * 10 +
          (b08 >> 8 & 0x0F);
}

void coges_reset(CogesKey* k) {
    uint8_t pday, pmonth;
    uint16_t pyear;
    decode_prod_date(k->blocks[0x08], &pday, &pmonth, &pyear);
    uint32_t elapsed = days_diff(pday, pmonth, pyear);

    for(uint8_t i = 0x10; i < 0x80; i++) {
        uint32_t v = 0xFFFFFFFF; // default: untouched

        switch(i) {
        case 0x10:
        case 0x14:
        case 0x3F:
        case 0x43: {
            v = ((k->blocks[COGES_B_KEYID] & 0xFF000000) >> 8) |
                (((elapsed / 1000 % 10) << 12) + ((elapsed / 100 % 10) << 8)) |
                (((elapsed / 10 % 10) << 4) + (elapsed % 10));
            block_checksum(&v, i);
            break;
        }
        case 0x11:
        case 0x15:
        case 0x40:
        case 0x44:
            v = k->blocks[COGES_B_KEYID];
            block_checksum(&v, i);
            break;

        case 0x12:
        case 0x16:
        case 0x41:
        case 0x45:
            v = 1;
            block_checksum(&v, i);
            break;

        case 0x13:
        case 0x17:
        case 0x42:
        case 0x46:
            v = 0x00040013;
            block_checksum(&v, i);
            break;

        case 0x18:
        case 0x1C:
        case 0x47:
        case 0x4B:
            v = 0x0000FEDC;
            block_checksum(&v, i);
            enc(&v);
            break;

        case 0x19:
        case 0x1D:
        case 0x48:
        case 0x4C:
            v = 0x00000123;
            block_checksum(&v, i);
            enc(&v);
            break;

        case 0x1A:
        case 0x1B:
        case 0x1E:
        case 0x1F:
        case 0x23:
        case 0x27:
        case 0x49:
        case 0x4A:
        case 0x4D:
        case 0x4E:
        case 0x50:
        case 0x52:
        case 0x54:
        case 0x56:
            v = 0;
            block_checksum(&v, i);
            enc(&v);
            break;

        case 0x20:
        case 0x24:
        case 0x4F:
        case 0x53:
            v = 0x00010000;
            block_checksum(&v, i);
            enc(&v);
            break;

        case 0x21:
        case 0x25: {
            // Recompute key from the already-overwritten vendor blocks (0x18/0x19),
            // matching the reference mykey_reset which calls
            // mykey_calculate_encryption_key here.
            uint32_t v18 = k->blocks[COGES_B_VEND_A];
            uint32_t v19 = k->blocks[COGES_B_VEND_B];
            enc(&v18);
            enc(&v19);
            uint32_t vendor = ((v18 << 16) | (v19 & 0x0000FFFF)) + 1;
            uint32_t key = ((uint32_t)k->uid) * vendor;
            // OTP: byteswap of block 6, two's-complement negate
            uint32_t b6 = k->blocks[COGES_B_OTP];
            uint32_t otp = ~__builtin_bswap32(b6) + 1;
            key *= otp;

            v = 0;
            block_checksum(&v, i);
            enc(&v);
            v ^= key;
            break;
        }

        case 0x22:
        case 0x26:
        case 0x51:
        case 0x55: {
            uint32_t pd = k->blocks[0x08];
            v = (pd & 0x0000FF00) << 8 | (pd & 0x00FF0000) >> 8 | (pd & 0xFF000000) >> 24;
            block_checksum(&v, i);
            enc(&v);
            break;
        }

        default:
            break; // keep 0xFFFFFFFF
        }

        k->blocks[i] = v;
    }
}

// ─── Set generic vendor ──────────────────────────────────────────────────────

void coges_set_generic_vendor(CogesKey* k) {
    // Set blocks 0x18/0x19 to a generic (non-reset) vendor.
    // Use base value 0x00000001 with checksum, then encode — produces values
    // that differ from the reset pattern (0x8FCD0F48 / 0xC0820007).
    uint32_t v18 = 0x00000001;
    block_checksum(&v18, COGES_B_VEND_A);
    enc(&v18);
    k->blocks[COGES_B_VEND_A] = v18;

    uint32_t v19 = 0x00000001;
    block_checksum(&v19, COGES_B_VEND_B);
    enc(&v19);
    k->blocks[COGES_B_VEND_B] = v19;

    // Also set backup vendor blocks to same values
    k->blocks[0x1C] = v18;
    k->blocks[0x1D] = v19;
    k->blocks[0x47] = v18;
    k->blocks[0x48] = v19;

    // Recompute encryption key from new vendor + existing OTP + UID.
    uint32_t d18 = v18;
    uint32_t d19 = v19;
    enc(&d18);
    enc(&d19);
    uint32_t vendor = ((d18 << 16) | (d19 & 0x0000FFFF)) + 1;
    uint32_t b6 = k->blocks[COGES_B_OTP];
    uint32_t otp = ~__builtin_bswap32(b6) + 1;
    uint32_t uid_low = (uint32_t)k->uid;
    k->key = uid_low * vendor * otp;
}
