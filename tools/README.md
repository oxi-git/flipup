# tools

Host-side Python scripts that operate on `.nfc` dumps captured with the
Flipper's stock NFC app. Python 3.8+, standard library only.

Part of [flipnfc](../README.md). These scripts write to dump files; writing a
patched dump back to a real card will brick it if you get it wrong.

| Script | Operation |
|--------|-----------|
| [`nfc_parser.py`](nfc_parser.py) | Read-only report for a MIFARE Classic dump |
| [`nfc_credit_editor.py`](nfc_credit_editor.py) | Rewrite the wallet value blocks in a MIFARE dump |
| [`coges_credit.py`](coges_credit.py) | Decode and rewrite a Coges MyKey dump |

```sh
python3 nfc_parser.py dump.nfc
python3 nfc_parser.py -v dump.nfc            # full block dump + trailers

python3 nfc_credit_editor.py dump.nfc 3000   # €30.00, in place
python3 nfc_credit_editor.py dump.nfc 3000 -o out.nfc

python3 coges_credit.py coges.nfc
python3 coges_credit.py coges.nfc --set 1000 -o out.nfc
python3 coges_credit.py coges.nfc --add 500 --date 10/12/26
```

The scripts print in Italian. `coges_credit.py` rounds down to the nearest
5 cents — the card cannot represent smaller steps, and it warns when a
remainder is dropped.
