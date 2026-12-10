#pragma once

#include <nfc/nfc.h>
#include <nfc/protocols/mf_classic/mf_classic.h>

// Try every key in Flipper's Mifare Classic key dictionaries against `block`
// (always as Key A), stopping at the first one that authenticates. Returns
// true and fills `out_key` on success.
//
// Reads the same files (in the same order) the stock NFC app's dictionary
// attack uses: the user dictionary first, then the read-only system
// dictionary shipped with the firmware. This recovers common default /
// manufacturer keys that key_cache.c has nothing for (card never
// cracked+cached by the stock reader) and that aren't in the small
// candidate_keys[] list.
//
// With ~500-600 keys total this can take up to a couple of minutes on real
// hardware — call it only as a last resort, after key_cache and
// candidate_keys have both failed.
bool dict_attack_find_key(Nfc* nfc, uint8_t block, MfClassicKey* out_key);
