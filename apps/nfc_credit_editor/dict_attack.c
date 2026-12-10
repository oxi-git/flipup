#include "dict_attack.h"

#include <furi.h>
#include <storage/storage.h>
#include <nfc/protocols/mf_classic/mf_classic_poller_sync.h>
#include <stdlib.h>

// Same files (and order) the stock NFC app's dictionary attack reads: the
// user dictionary first (custom/previously-added keys), then the read-only
// system dictionary shipped with the firmware.
static const char* dict_paths[] = {
    "/ext/nfc/assets/mf_classic_dict_user.nfc",
    "/ext/nfc/assets/mf_classic_dict.nfc",
};
#define DICT_PATH_COUNT (sizeof(dict_paths) / sizeof(dict_paths[0]))

// Cap how much of a dictionary file we'll buffer at once; the shipped system
// dictionary is a few KB, this just guards against a malformed/huge file.
#define DICT_MAX_FILE_SIZE (128 * 1024)

static int hex_nibble(char c) {
    if(c >= '0' && c <= '9') return c - '0';
    if(c >= 'a' && c <= 'f') return c - 'a' + 10;
    if(c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// Parse a dictionary line "AABBCCDDEEFF" (12 hex chars) into a 6-byte key.
// Trailing comments/whitespace on the line are ignored (`len` covers only the
// line's content up to the terminator).
static bool parse_key_line(const char* line, size_t len, MfClassicKey* key) {
    if(len < MF_CLASSIC_KEY_SIZE * 2) return false;
    for(size_t i = 0; i < MF_CLASSIC_KEY_SIZE; i++) {
        int hi = hex_nibble(line[i * 2]);
        int lo = hex_nibble(line[i * 2 + 1]);
        if(hi < 0 || lo < 0) return false;
        key->data[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

static bool try_dict_file(Nfc* nfc, uint8_t block, const char* path, MfClassicKey* out_key) {
    Storage* storage = furi_record_open(RECORD_STORAGE);
    File* f = storage_file_alloc(storage);
    bool found = false;

    if(storage_file_open(f, path, FSAM_READ, FSOM_OPEN_EXISTING)) {
        uint64_t size = storage_file_size(f);
        if(size > 0 && size <= DICT_MAX_FILE_SIZE) {
            char* buf = malloc((size_t)size + 1);
            if(buf) {
                uint16_t got = storage_file_read(f, buf, (uint16_t)size);
                buf[got] = '\0';

                size_t i = 0;
                while(i < got && !found) {
                    size_t start = i;
                    while(i < got && buf[i] != '\n' && buf[i] != '\r') i++;
                    size_t len = i - start;
                    while(i < got && (buf[i] == '\n' || buf[i] == '\r')) i++;

                    if(len > 0 && buf[start] != '#') {
                        MfClassicKey key;
                        if(parse_key_line(&buf[start], len, &key)) {
                            MfClassicBlock tmp;
                            MfClassicError err = mf_classic_poller_sync_read_block(
                                nfc, block, &key, MfClassicKeyTypeA, &tmp);
                            if(err == MfClassicErrorNone) {
                                *out_key = key;
                                found = true;
                            }
                        }
                    }
                }
                free(buf);
            }
        }
        storage_file_close(f);
    }
    storage_file_free(f);
    furi_record_close(RECORD_STORAGE);
    return found;
}

bool dict_attack_find_key(Nfc* nfc, uint8_t block, MfClassicKey* out_key) {
    for(size_t i = 0; i < DICT_PATH_COUNT; i++) {
        if(try_dict_file(nfc, block, dict_paths[i], out_key)) return true;
    }
    return false;
}
