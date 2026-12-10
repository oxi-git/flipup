#include "key_cache.h"

#include <furi.h>
#include <storage/storage.h>
#include <flipper_format/flipper_format.h>

#define KEY_CACHE_FOLDER "/ext/nfc/.cache"

bool key_cache_load_sector(
    uint8_t sector,
    const uint8_t* uid,
    size_t uid_len,
    MfClassicKey* key_a,
    bool* has_a,
    MfClassicKey* key_b,
    bool* has_b) {
    *has_a = false;
    *has_b = false;

    // Build "/ext/nfc/.cache/<UID hex>.keys"
    FuriString* path = furi_string_alloc();
    furi_string_set_str(path, KEY_CACHE_FOLDER "/");
    for(size_t i = 0; i < uid_len; i++) {
        furi_string_cat_printf(path, "%02X", uid[i]);
    }
    furi_string_cat_str(path, ".keys");

    Storage* storage = furi_record_open(RECORD_STORAGE);
    FlipperFormat* ff = flipper_format_buffered_file_alloc(storage);
    FuriString* tmp = furi_string_alloc();

    do {
        if(!flipper_format_buffered_file_open_existing(ff, furi_string_get_cstr(path))) break;

        uint32_t version = 0;
        if(!flipper_format_read_header(ff, tmp, &version)) break;

        uint64_t key_a_mask = 0, key_b_mask = 0;
        if(!flipper_format_read_hex_uint64(ff, "Key A map", &key_a_mask, 1)) break;
        if(!flipper_format_read_hex_uint64(ff, "Key B map", &key_b_mask, 1)) break;

        // Keys are stored in ascending sector order (KeyA then KeyB per sector).
        // Read forward through every present key up to the target sector so the
        // buffered reader stays in sync; only keep the ones for `sector`.
        for(uint8_t s = 0; s <= sector; s++) {
            MfClassicKey k;
            if(key_a_mask & (1ULL << s)) {
                furi_string_printf(tmp, "Key A sector %d", s);
                if(flipper_format_read_hex(
                       ff, furi_string_get_cstr(tmp), k.data, MF_CLASSIC_KEY_SIZE) &&
                   s == sector) {
                    *key_a = k;
                    *has_a = true;
                }
            }
            if(key_b_mask & (1ULL << s)) {
                furi_string_printf(tmp, "Key B sector %d", s);
                if(flipper_format_read_hex(
                       ff, furi_string_get_cstr(tmp), k.data, MF_CLASSIC_KEY_SIZE) &&
                   s == sector) {
                    *key_b = k;
                    *has_b = true;
                }
            }
        }
    } while(false);

    flipper_format_buffered_file_close(ff);
    flipper_format_free(ff);
    furi_string_free(tmp);
    furi_string_free(path);
    furi_record_close(RECORD_STORAGE);

    return *has_a || *has_b;
}
