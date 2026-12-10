# nfc_credit_editor

Flipper Zero app. Reads the credit stored on a MIFARE Classic 1K wallet or a
Coges MyKey (`ST25TB` / `SRIX4K`) card and writes a new value.

Part of [flipnfc](../../README.md). Read the warning there before using it.

## Build

```sh
ufbt              # -> dist/nfc_credit_editor.fap
ufbt launch       # install and run on an attached Flipper
```

Copy `dist/nfc_credit_editor.fap` to `/ext/apps/NFC/` on the SD card to install
by hand. Built against SDK target 7, API 88.2 (firmware 1.5.1).

## Flow

```
                        Menu
                          │
        ┌─────────────────┴──────────────────┐
    Mifare wallet                    Coges MyKey
        │                                  │
        │                    ┌─────────────┴─────────────┐
        │              Edit credit                Init new card
        │                    │                         │
        │                    │                    Confirm reset
        │                    │                    (sets do_reset)
        └────────┬───────────┴─────────────┬───────────┘
                 v                         │
              Reading <────────────────────┘
                 │
       ┌─────────┴──────────┐
  do_reset set        normal read
       │                    │
       v                    v
    Writing          Show balance
       ^                    │
       │                    v
       │              Input cents
       │                    │
       └────────────────────┘
       │
       v
     Done ──┬── Re-edit ──> Input cents
            └── Scan ─────> Reading

  Any failure goes to Error, which returns to Reading, or to Input cents
  when the error came from a rejected value.
```

## Source map

| File | Responsibility |
|------|----------------|
| `nfc_credit_editor.c` | app entry point, scene handler table, value-block decode and patch |
| `nfc_credit_editor.h` | `App` struct, scene and event enums, layout constants |
| `scenes.c` | every screen, the read and write worker threads, card probing |
| `coges.c/.h` | MyKey engine: key derivation, block checksums, credit history, factory reset |
| `key_cache.c/.h` | reads per-sector keys the stock NFC app cached under `/ext/nfc/.cache/` |
| `dict_attack.c/.h` | KeyA dictionary attack over the stock key files |

## Card layouts

### MIFARE Classic 1K wallet

Blocks 4, 5 and 6 in sector 1 hold three copies of a value record:

```
byte  0        1      2..3     4      5..6        7..10     11..12   13..14   15
      counter  ?      config   ?      balance LE   MAC       ?        const    checksum
                                      (cents)      (untouched)                  (untouched)
```

Decoding takes the copy with the highest counter as current and the lowest as
previous. Writing sets the old current copy to the previous balance and gives
the other two `new_balance` and `counter + 1`. Checksum and MAC are not
recomputed, because the reader does not verify them for this record type.

### Coges MyKey

| Block | Role |
|-------|------|
| `0x05` | lock id |
| `0x06` | OTP |
| `0x07` | KEYID |
| `0x12` / `0x16` | operation counter (redundant pair) |
| `0x18` / `0x19` | vendor, encrypted |
| `0x21` / `0x25` | current credit, encrypted with the derived key |
| `0x23` / `0x27` | previous credit |
| `0x34`–`0x3B` | circular transaction history |
| `0x3C` | transaction pointer |

The key is `UID × VENDOR × OTP`, where `VENDOR` comes out of `0x18` and `0x19`
and `OTP = ~byteswap(block 0x06) + 1`.

Only blocks between `0x12` and `0x3C` that actually changed are written. Everything
below `0x12` (lock, OTP, system) is left alone, so the counters do not wear and
no tearing countermeasure is needed. After the write the app reads `0x21`, `0x25`
and `0x3C` back and reports a mismatch as a verification failure.

The operation counter in `0x12` is normalised to `0x16 & 0x00FFFFFF` rather than
incremented. Incrementing it alone leaves an invalid checksum, and real dumps
show the pair is not a sequential counter.

## Key recovery (MIFARE)

Needed before sector 1 can be read. Tried in this order:

1. `/ext/nfc/.cache/<UID>.keys`, the keys the stock NFC app cracked and cached.
   Reading the card once with the stock app is enough for cards with per-UID
   diversified keys.
2. `candidate_keys[]` in `scenes.c`, a handful of KeyA values seen on retail
   cards. Add your own.
3. A dictionary attack over `/ext/nfc/assets/mf_classic_dict_user.nfc` then
   `mf_classic_dict.nfc`. KeyA only, around 500–600 keys, a couple of minutes on
   hardware.

## Status

Builds clean for API 88.2 with no warnings. The Coges crypto and the MIFARE
value-block patching are verified against host-side round-trips on real dumps.
The NFC flow itself (reading, dictionary attack, writing to a live card) has not
run on hardware yet.
