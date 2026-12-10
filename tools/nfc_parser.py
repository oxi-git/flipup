#!/usr/bin/env python3
"""
Parser READ-ONLY per dump NFC del Flipper Zero (Mifare Classic 1K a "borsellino").

Apre i file .nfc e mostra in chiaro:
  - metadati (UID, ATQA, SAK, tipo)
  - il gruppo valore del Settore 1 (blocchi 4/5/6): contatore, saldo attuale/precedente
  - opzionalmente il dump di tutti i blocchi con i sector trailer (chiavi/access bits)

NON modifica i file, NON scrive su carta, NON ricalcola/forgia checksum: legge e basta.

Uso:
  python nfc_parser.py                 # analizza tutti i *.nfc nella cartella corrente
  python nfc_parser.py file1.nfc ...   # analizza i file indicati
  python nfc_parser.py -v              # mostra anche il dump completo dei blocchi
"""

import sys
import glob
import os

VALUE_BLOCKS = (4, 5, 6)   # Settore 1: gruppo valore ridondante (anti-tearing)


def parse_nfc_file(path):
    """Legge un .nfc del Flipper -> (meta: dict, blocks: dict[int, list[int|None]])."""
    meta, blocks = {}, {}
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("Block "):
                head, _, data = line.partition(":")
                idx = int(head.split()[1])
                # '??' = byte sconosciuto nel dump -> None
                blocks[idx] = [None if t == "??" else int(t, 16) for t in data.split()]
            elif ":" in line:
                k, _, v = line.partition(":")
                meta[k.strip()] = v.strip()
    return meta, blocks


def le16(b, off):
    """Intero 16 bit little-endian da b[off:off+2], oppure None se dati mancanti."""
    if off + 1 >= len(b) or b[off] is None or b[off + 1] is None:
        return None
    return b[off] | (b[off + 1] << 8)


def euro(v):
    return "??" if v is None else f"€ {v/100:.2f}"


def hexrow(b, sep=" "):
    return sep.join("??" if x is None else f"{x:02X}" for x in b)


def decode_value_group(blocks):
    """
    Decodifica il gruppo valore (blocchi 4/5/6).
    Formato osservato su questi dump:
      byte 0      = contatore di transazione (cresce a ogni operazione)
      byte 5-6 LE = saldo in centesimi
    Il saldo 'attuale' e' quello col contatore piu' alto (di norma in 2 copie);
    il 'precedente' e' il blocco col contatore piu' basso.
    """
    recs = []
    for idx in VALUE_BLOCKS:
        if idx in blocks and len(blocks[idx]) >= 7:
            recs.append({
                "block": idx,
                "counter": blocks[idx][0],
                "balance": le16(blocks[idx], 5),
                "raw": blocks[idx],
            })
    valid = [r for r in recs if r["counter"] is not None]
    if not valid:
        return None
    cur = max(valid, key=lambda r: r["counter"])
    prev = min(valid, key=lambda r: r["counter"])
    return {"records": recs, "current": cur, "previous": prev}


def print_field_map(rec):
    """Interpretazione byte-per-byte del record valore (campi incerti marcati con '?')."""
    b = rec["raw"]
    print("  Mappa record valore (blocco attuale):")
    rows = [
        ("[0]",     "contatore",  f"{b[0]:02X}  (={b[0]})"),
        ("[1]",     "?",          hexrow(b[1:2])),
        ("[2-3]",   "config?",    f"{le16(b, 2)}"),
        ("[4]",     "?",          hexrow(b[4:5])),
        ("[5-6]",   "SALDO cent", f"{le16(b, 5)}   ({euro(le16(b, 5))})"),
        ("[7-10]",  "firma/MAC?", hexrow(b[7:11])),
        ("[11-12]", "?",          hexrow(b[11:13])),
        ("[13-14]", "costante",   f"{le16(b, 13)}"),
        ("[15]",    "checksum",   hexrow(b[15:16])),
    ]
    for off, name, val in rows:
        print(f"    {off:<8}{name:<11}= {val}")


def print_report(path, meta, blocks, dump_blocks=False):
    print("=" * 70)
    print(f"File : {os.path.basename(path)}")
    print(f"Tipo : {meta.get('Device type', '?')} / {meta.get('Mifare Classic type', '?')}")
    print(f"UID  : {meta.get('UID', '?')}   ATQA {meta.get('ATQA', '?')}   SAK {meta.get('SAK', '?')}")
    print("-" * 70)

    vg = decode_value_group(blocks)
    if vg:
        print("Gruppo valore (Settore 1 - blocchi 4/5/6):")
        for r in vg["records"]:
            tag = "  <- ATTUALE" if r is vg["current"] else ("  (precedente)" if r is vg["previous"] else "")
            cnt = "??" if r["counter"] is None else f"{r['counter']:>3}"
            bal = "??" if r["balance"] is None else str(r["balance"])
            print(f"  Blocco {r['block']:>2}  cnt={cnt}  saldo={bal:>5} cent = {euro(r['balance']):>9}{tag}")

        top = vg["current"]["counter"]
        top_recs = [r for r in vg["records"] if r["counter"] == top]
        coherent = len({r["balance"] for r in top_recs}) == 1
        print(f"\n  SALDO ATTUALE    : {euro(vg['current']['balance'])}"
              f"   (contatore {top}, {len(top_recs)} copie {'coerenti' if coherent else 'DISALLINEATE'})")
        print(f"  saldo precedente : {euro(vg['previous']['balance'])}"
              f"   (contatore {vg['previous']['counter']})")
        print()
        print_field_map(vg["current"])
    else:
        print("  (nessun blocco valore riconosciuto)")

    if dump_blocks:
        print("-" * 70)
        print("Tutti i blocchi:")
        for idx in sorted(blocks):
            b = blocks[idx]
            extra = ""
            if idx % 4 == 3 and len(b) == 16:   # sector trailer
                extra = (f"   [trailer S{idx // 4}] "
                         f"KeyA={hexrow(b[0:6])} Acc={hexrow(b[6:10])} KeyB={hexrow(b[10:16])}")
            print(f"  B{idx:>2} (S{idx // 4}): {hexrow(b)}{extra}")
    print()
    return vg


def main(argv):
    dump_blocks = False
    files = []
    for a in argv:
        if a in ("-v", "--all-blocks"):
            dump_blocks = True
        else:
            files.append(a)

    if not files:
        files = sorted(glob.glob("*.nfc"))
    if not files:
        print("Nessun file .nfc trovato. Passa i file come argomenti "
              "o esegui lo script nella cartella dei dump.")
        return 1

    summary = []
    for path in files:
        try:
            meta, blocks = parse_nfc_file(path)
        except Exception as e:
            print(f"[!] Errore leggendo {path}: {e}")
            continue
        vg = print_report(path, meta, blocks, dump_blocks)
        summary.append((os.path.basename(path), meta.get("UID", "?"), vg))

    if len(summary) > 1:
        print("=" * 70)
        print("Riepilogo:")
        print(f"  {'File':<34}{'UID':<15}{'Attuale':>10}{'Precedente':>13}")
        for name, uid, vg in summary:
            cur = euro(vg["current"]["balance"]) if vg else "-"
            prev = euro(vg["previous"]["balance"]) if vg else "-"
            print(f"  {name:<34}{uid:<15}{cur:>10}{prev:>13}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
