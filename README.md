# flipnfc

Research tooling for contactless fare-media cards.

Two parts:

- **`apps/nfc_credit_editor/`** — Flipper Zero app (FAP) that reads and rewrites
  the stored credit of two card families: a MIFARE Classic 1K "wallet" and a
  Coges MyKey (ST25TB / SRIX4K).
- **`tools/`** — host-side Python scripts that do the same on `.nfc` dumps taken
  with the Flipper's NFC app.

> **Read this first.** Only use this on cards you own or have written
> permission to test. Modifying the balance of a fare card you do not own is
> theft or fraud in most jurisdictions. Running these tools can also
> permanently brick a card (see the warning under *Init new card*). The authors
> accept no liability; the code is published for interoperability research,
> protocol documentation and security assessment on your own property.

---

## Contents

- [What it does](#what-it-does)
- [Build and install](#build-and-install)
- [Using the app](#using-the-app)
- [Using the Python tools](#using-the-python-tools)
- [Card layouts](#card-layouts)
- [Key recovery order (MIFARE)](#key-recovery-order-mifare)
- [Verification status](#verification-status)
- [Repo layout](#repo-layout)
- [Credits](#credits)

---

## What it does

Two independent data formats, one UI. Pick the card type from the menu — the
app does not auto-detect, because sniffing one protocol while an
ISO14443-A/B card is in the field desynchronises the poller on real hardware.

**MIFARE Classic 1K wallet.** Sector 1 holds three redundant copies of a
record (blocks 4, 5, 6). Byte 0 is a transaction counter, bytes 5–6 are the
balance in cents, little-endian. The app reads the three copies, takes the one
with the highest counter as "current", and rewrites it the way a terminal does:
the old current copy becomes the previous one, the other two get the new
balance and counter+1. Checksum (byte 15) and MAC (bytes 7–10) are left
untouched — the reader does not verify them for this record type.

**Coges MyKey.** Credit lives in encrypted EEPROM blocks; the encryption key is
derived as `UID * VENDOR * OTP`. Plain `--set` (or "Edit credit" from a higher
value) appends a transaction to the circular history buffer; a lower value
rewrites the credit absolutely. Same algorithm as the MIKAI reference
implementation, ported to C and cross-checked against the Python version.

---

## Build and install

Requires [`ufbt`](https://github.com/flipperdevices/flipperzero-ufbt)
(`pip install ufbt`). Built and verified against SDK target 7, API 87.1.

```sh
cd apps/nfc_credit_editor
ufbt            # -> dist/nfc_credit_editor.fap
ufbt launch     # install and run on an attached Flipper
```

To install manually, copy `dist/nfc_credit_editor.fap` to
`/ext/apps/NFC/` on the SD card.

---

## Using the app

1. Start the app → pick **Mifare Classic wallet** or **Coges MyKey (ST25TB)**.
2. Put the card on the back of the Flipper. The LED blinks blue while scanning.
3. The current balance, previous balance and (for Coges) the card UID are shown.
4. **Edit** → type the new balance in cents (`2550` = €25.50, max `9999`) →
   put the card down again → the app writes and shows a progress counter.
5. **Done** screen: *Re-edit* changes the value again, *Scan* reads another card.

`Back` on the card-type menu exits the app. `Back` during a write is swallowed
on purpose — interrupting mid-write is how cards get corrupted.

### Init new card (destructive)

Under **Coges MyKey → Init new card** there is a factory-reset path. It wipes
the vendor area, the derived key and the whole transaction history, writes a
generic vendor ID, then charges the amount you enter. **The original card data
is gone for good** and the card will most likely be rejected by the terminal it
belongs to. This exists for recovering cards that were left in a reset state by
another tool; it is not something to run casually.

---

## Using the Python tools

All three read/write the Flipper's plain-text `.nfc` dump format. Python 3.8+,
no dependencies.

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

The rewritten dump can be written back to a card from the Flipper's NFC app
(*Mifare Classic → Write*, or the ST25TB write option), assuming the card's
access conditions allow it.

The Python tools print in Italian; the README and the app UI are English.

---

## Card layouts

### MIFARE Classic wallet record (blocks 4/5/6)

| Offset | Meaning |
|--------|---------|
| `[0]` | transaction counter |
| `[1]` | unknown |
| `[2:4]` | config |
| `[4]` | unknown |
| `[5:7]` | **balance, cents, little-endian** |
| `[7:11]` | MAC / signature (left untouched) |
| `[11:13]` | unknown |
| `[13:15]` | constant |
| `[15]` | checksum (left untouched) |

Two copies carry the highest counter (they must agree); the third holds the
previous balance. Run the parser after a write to confirm the three copies are
still coherent.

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

Only EEPROM blocks from `0x12` to `0x3C` that actually changed are written.
OTP, lock and system blocks below `0x12` are never touched, so there is no
counter wear and no need for a tearing countermeasure.

After writing, the app reads back `0x21`, `0x25` and `0x3C` and reports a
verification failure on mismatch.

---

## Key recovery order (MIFARE)

To read sector 1 the app needs its key. Tried in this order:

1. **`/ext/nfc/.cache/<UID>.keys`** — the stock NFC app writes every key it
   cracks here on a successful read. Reading the card once with the stock app
   is enough for cards with per-UID diversified keys.
2. **Built-in candidate list** — a handful of KeyA values seen on retail
   cards (see `candidate_keys[]` in `scenes.c`). Add your own.
3. **Dictionary attack** — `/ext/nfc/assets/mf_classic_dict_user.nfc`, then the
   system dictionary, KeyA only, same files and order as the stock app. Around
   500–600 keys; on hardware this can take a couple of minutes, which is why the
   reading popup warns about it.

---

## Verification status

Verified:

- Builds cleanly with `ufbt` (SDK f7, API 87.1), no warnings. Both the release
  `.fap` and the debug ELF link.
- The Coges crypto is validated against real dumps: `tools/coges_credit.py`
  decodes `Coges.nfc` to €0.08 current / €0.53 previous with a stable key, and a
  `--set 1000` round-trip re-reads as €10.00 current / €8.00 previous.
- The MIFARE tool round-trips: a dump with counter 5 / €20.00 patched to
  `3000` re-parses as counter 6 / €30.00 on two coherent copies, with €20.00 as
  the previous balance.
- `coges.c` and `coges_credit.py` implement the same algorithm and agree on the
  same input.

**Not verified:** the NFC flow on physical hardware. Reading, the dictionary
attack, and writing to a live card have not been exercised on a device. Treat
the write paths as unproven until you have tested them on a card you are willing
to lose.

Known quirk carried over on purpose: the operation counter (block `0x12`) is
*normalised* to its redundant pair `0x16` rather than incremented. Advancing it
alone leaves an invalid checksum, and real dumps show the pair is not a
sequential counter at all.

---

## Repo layout

```
apps/nfc_credit_editor/
  nfc_credit_editor.c/.h   app entry point, scene table, value-block helpers
  scenes.c                 all screens: read, write, menus, errors
  coges.c/.h               MyKey credit engine (encryption, checksums, reset)
  key_cache.c/.h           reads keys cracked by the stock NFC app
  dict_attack.c/.h         dictionary attack over the stock key files
  application.fam          FAP manifest
tools/
  nfc_parser.py            read-only dump report
  nfc_credit_editor.py     rewrite a MIFARE wallet dump
  coges_credit.py          rewrite a Coges MyKey dump
```

No card dumps are committed — `.gitignore` blocks `*.nfc` and `dumps/`, because
they contain real UIDs.

---

## Credits

- MIKAI (`mykey.c`, Lilz) — the Coges MyKey algorithm.
- `flipperdevices/flipperzero-firmware` — NFC poller APIs and the key-cache
  format.
