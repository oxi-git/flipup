# flipnfc

[![Build FAP](https://github.com/oxi-git/flipnfc/actions/workflows/build-fap.yml/badge.svg)](https://github.com/oxi-git/flipnfc/actions/workflows/build-fap.yml)

Reads the credit stored on two contactless fare-card families and writes a new
value: a MIFARE Classic 1K wallet and a Coges MyKey (`ST25TB` / `SRIX4K`) card.
The same two operations exist twice, once for the Flipper Zero and once for
`.nfc` dumps captured with it.

| Part | Runs on | Notes |
|------|---------|-------|
| [`apps/nfc_credit_editor/`](apps/nfc_credit_editor/) | Flipper Zero | Talks to the card directly through the NFC poller. |
| [`tools/`](tools/) | Desktop | Works on `.nfc` dumps; the result goes back to the card from the stock NFC app. |

---

## Read this first

Use this on cards you own or have written permission to test. Editing the
balance of a fare card you do not own is theft or fraud in most jurisdictions.

Both write paths touch card memory. A wrong write can brick a card, and the
*Init new card* path overwrites data that cannot be recovered. Test on a card
you are prepared to lose.

Published for protocol documentation and security assessment on your own
property. No warranty, see [LICENSE](LICENSE).

---

## Contents

- [Quick start](#quick-start)
- [Using the Flipper app](#using-the-flipper-app)
- [Init new card (destructive)](#init-new-card-destructive)
- [Using the Python tools](#using-the-python-tools)
- [Card layouts](#card-layouts)
- [How the MIFARE key is found](#how-the-mifare-key-is-found)
- [What has been verified](#what-has-been-verified)
- [Repo layout](#repo-layout)
- [Credits](#credits)

---

## Quick start

### Flipper app

Requires [`ufbt`](https://github.com/flipperdevices/flipperzero-ufbt)
(`pip install ufbt`).

```sh
cd apps/nfc_credit_editor
ufbt              # -> dist/nfc_credit_editor.fap
ufbt launch       # install and run on an attached Flipper
```

Copy `dist/nfc_credit_editor.fap` to `/ext/apps/NFC/` on the SD card if you
prefer to install by hand. Prebuilt files are attached to
[releases](https://github.com/oxi-git/flipnfc/releases), and every `v*` tag
builds one in CI.

### Python tools

Python 3.8+, no dependencies:

```sh
python3 tools/nfc_parser.py dump.nfc
```

---

## Using the Flipper app

1. Start the app and pick **Mifare Classic wallet** or **Coges MyKey (ST25TB)**.
   The card type is never auto-detected. Sniffing one protocol while an
   ISO14443-A/B card is in the field desynchronises the poller on real hardware.
2. Hold the card against the back of the Flipper. The LED blinks blue while it
   scans.
3. The screen shows the current balance and the previous one, plus the card UID.
4. **Edit** → type the new balance in cents (`2550` = €25.50, max `9999`) →
   tap the card again → the app writes, counting blocks as it goes.
5. **Done** screen: *Re-edit* sets another value, *Scan* reads the next card.

`Back` on the card-type menu exits the app. `Back` during a write is ignored on
purpose, because interrupting mid-write is how cards get corrupted.

### Init new card (destructive)

**Coges MyKey → Init new card** is a factory reset. It wipes the vendor area,
the derived key and the entire transaction history, writes a generic vendor ID,
then charges the amount you enter.

The original card data is gone for good, and the issuing terminal will almost
certainly reject the card afterwards. This exists to recover cards another tool
left in a reset state, not as a normal operation.

---

## Using the Python tools

All three read the Flipper's plain-text `.nfc` dump format.

```sh
# Read-only report: balances, field map, optional full block dump
python3 tools/nfc_parser.py dump.nfc
python3 tools/nfc_parser.py -v dump.nfc

# Rewrite a MIFARE wallet dump (in place, or -o out.nfc)
python3 tools/nfc_credit_editor.py dump.nfc 3000            # €30.00

# Coges MyKey: show / set / add
python3 tools/coges_credit.py coges.nfc
python3 tools/coges_credit.py coges.nfc --set 1000 -o out.nfc
python3 tools/coges_credit.py coges.nfc --add 500 --date 10/12/26
```

Send the patched dump back with the Flipper's stock NFC app (*Mifare Classic →
Write*, or the ST25TB write option). This only works when the card's access
conditions allow it.

The Python scripts print in Italian. The README and the app UI are in English.

---

## Card layouts

### MIFARE Classic wallet record (blocks 4, 5, 6)

Sector 1 holds three copies of the same record. Two of them carry the highest
counter and agree with each other; the third holds the previous balance.

| Offset | Meaning |
|--------|---------|
| `[0]` | transaction counter |
| `[1]` | unknown |
| `[2:4]` | config |
| `[4]` | unknown |
| `[5:7]` | balance in cents, little-endian |
| `[7:11]` | MAC / signature, left untouched |
| `[11:13]` | unknown |
| `[13:15]` | constant |
| `[15]` | checksum, left untouched |

A write behaves like a terminal. The old current copy becomes the previous one,
the other two get the new balance and `counter + 1`. Checksum and MAC are not
recomputed, because the reader does not verify them for this record type. Run
`nfc_parser.py` afterwards to confirm the three copies still agree.

### Coges MyKey (SRIX4K block numbers)

| Block | Role |
|-------|------|
| `0x05` | lock id |
| `0x06` | OTP |
| `0x07` | KEYID |
| `0x12` / `0x16` | operation counter (redundant pair) |
| `0x18` / `0x19` | vendor (encrypted) |
| `0x21` / `0x25` | current credit (encrypted with key) |
| `0x23` / `0x27` | previous credit (checksum + encode only) |
| `0x34`–`0x3B` | circular transaction history |
| `0x3C` | transaction pointer |

The key is `UID × VENDOR × OTP`. Raising the balance appends a transaction to
the circular history buffer; lowering it rewrites the credit absolutely.

Only EEPROM blocks between `0x12` and `0x3C` that actually changed are written.
OTP, lock and system blocks below `0x12` are never touched, so nothing wears the
counters and no tearing countermeasure is needed. After writing, the app reads
`0x21`, `0x25` and `0x3C` back and reports a verification failure if they do not
match.

One quirk is carried over from the reference implementation on purpose. The
operation counter in `0x12` is normalised to its redundant pair `0x16` instead
of being incremented. Incrementing it alone leaves an invalid checksum, and real
dumps show the pair is not a sequential counter at all.

---

## How the MIFARE key is found

Sector 1 needs its key before it can be read. The app tries, in order:

1. **`/ext/nfc/.cache/<UID>.keys`**. The stock NFC app records every key it
   cracks on a successful read. Reading the card once with the stock app is
   enough for cards with per-UID diversified keys.
2. **Built-in candidate list**. A handful of KeyA values seen on retail cards,
   in `candidate_keys[]` in `scenes.c`. Add your own.
3. **Dictionary attack**, over `/ext/nfc/assets/mf_classic_dict_user.nfc` then
   the system dictionary. KeyA only, same files and order as the stock app.
   Around 500–600 keys, which takes a couple of minutes on hardware. The
   reading popup warns about the wait.

---

## What has been verified

- Builds with `ufbt` for target 7, API 88.2 (firmware 1.5.1), no warnings. Both
  the release `.fap` and the debug ELF link.
- Coges crypto against real dumps: `tools/coges_credit.py` decodes `Coges.nfc`
  to €0.08 current and €0.53 previous with a stable key, and a `--set 1000`
  round-trip re-reads as €10.00 current and €8.00 previous.
- MIFARE round-trip: a dump with counter 5 and €20.00 patched to `3000`
  re-parses as counter 6 and €30.00 on two coherent copies, with €20.00 as the
  previous balance.
- `coges.c` and `coges_credit.py` implement the same algorithm and agree on the
  same input.

What has not been verified is the NFC flow on physical hardware. Reading the
dictionary attack and writing to a live card have never run on a device. Treat
both write paths as unproven until you have tried them on a card you are willing
to lose.

---

## Repo layout

```
apps/nfc_credit_editor/
  application.fam            FAP manifest
  assets/icon.png            app icon (10×10)
  nfc_credit_editor.c/.h     entry point, scene table, value-block helpers
  scenes.c                   every screen: read, write, menus, errors
  coges.c/.h                 MyKey credit engine (key derivation, checksums,
                             history, factory reset)
  key_cache.c/.h             reads keys cracked by the stock NFC app
  dict_attack.c/.h           dictionary attack over the stock key files
tools/
  nfc_parser.py              read-only dump report
  nfc_credit_editor.py       rewrite a MIFARE wallet dump
  coges_credit.py            rewrite a Coges MyKey dump
.github/workflows/
  build-fap.yml              CI: build on every push/PR, attach .fap to v* tags
```

No card dumps are committed. `.gitignore` blocks `*.nfc` and `dumps/`, because
they contain real UIDs and personal card data.

---

## Credits

- MIKAI (`mykey.c`, Lilz) for the Coges MyKey algorithm.
- [`flipperdevices/flipperzero-firmware`](https://github.com/flipperdevices/flipperzero-firmware)
  for the NFC poller APIs and the key-cache format.
