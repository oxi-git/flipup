#pragma once

#include <nfc/protocols/mf_classic/mf_classic.h>

// Recover the sector keys that the stock Flipper NFC reader stores after it
// cracks a Mifare Classic card. On every successful read the firmware writes the
// recovered per-sector keys to /ext/nfc/.cache/<UID>.keys ("Flipper NFC keys"
// format). We reuse that file so this editor can work on cards whose keys are
// diversified per UID (and therefore are NOT in any static candidate list),
// exactly like the reader does — the user just has to have read the card once.
//
// Loads KeyA/KeyB for the requested sector. Returns true if at least one key was
// found. has_a/has_b report which of the two were present in the cache file.
bool key_cache_load_sector(
    uint8_t sector,
    const uint8_t* uid,
    size_t uid_len,
    MfClassicKey* key_a,
    bool* has_a,
    MfClassicKey* key_b,
    bool* has_b);
