#!/usr/bin/env python3
"""
Editor del credito per dump NFC Flipper Zero (Mifare Classic 1K - borsellino).

Modifica i blocchi valore (4/5/6) impostando un nuovo saldo in centesimi,
mantenendo coerente la struttura ridondante anti-tearing e aggiornando
il contatore di transazione.

Uso:
  python nfc_credit_editor.py <file.nfc> <centesimi>
  python nfc_credit_editor.py <file.nfc> <centesimi> [--output <out.nfc>]

Esempio:
  python nfc_credit_editor.py 20_credit.nfc 2000          # setta €20.00
  python nfc_credit_editor.py card.nfc 500 --output mod.nfc
"""

import sys
import os
import re
import argparse

VALUE_BLOCKS = (4, 5, 6)


def parse_nfc_file(path):
    """Legge il file .nfc -> lista di righe grezze + dict blocchi."""
    lines = []
    blocks = {}
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            lines.append(line)
            stripped = line.strip()
            if stripped.startswith("Block "):
                head, _, data = stripped.partition(":")
                idx = int(head.split()[1])
                raw = [None if t == "??" else int(t, 16) for t in data.split()]
                blocks[idx] = raw
    return lines, blocks


def le16_encode(value):
    """Codifica un intero a 16 bit little-endian -> [lo, hi]."""
    lo = value & 0xFF
    hi = (value >> 8) & 0xFF
    return [lo, hi]


def decode_value_group(blocks):
    """
    Decodifica il gruppo valore dai blocchi 4/5/6.
    Ritorna (current_block_idx, prev_block_idx, current_counter).
    """
    recs = []
    for idx in VALUE_BLOCKS:
        b = blocks.get(idx)
        if b and len(b) >= 7 and b[0] is not None:
            recs.append((idx, b[0]))  # (block_idx, counter)

    if not recs:
        return None, None, None

    recs.sort(key=lambda x: x[1])
    prev_idx = recs[0][0]
    cur_idx = recs[-1][0]
    cur_counter = recs[-1][1]
    return cur_idx, prev_idx, cur_counter


def patch_block(block, new_balance_cents, new_counter):
    """
    Crea una copia del blocco con saldo e contatore aggiornati.
    Modifica byte[0]=counter, byte[5-6]=saldo LE.
    Tutti gli altri byte rimangono invariati.
    """
    b = list(block)
    b[0] = new_counter & 0xFF
    bal = le16_encode(new_balance_cents)
    b[5] = bal[0]
    b[6] = bal[1]
    return b


def blocks_to_line(idx, block):
    """Formatta un blocco come riga .nfc."""
    hex_bytes = " ".join("??" if x is None else f"{x:02X}" for x in block)
    return f"Block {idx}: {hex_bytes}\n"


def rewrite_file(original_lines, patched_blocks):
    """
    Riscrive le righe del file sostituendo i blocchi modificati.
    Ritorna la lista di righe aggiornata.
    """
    out = []
    block_re = re.compile(r"^Block (\d+):")
    for line in original_lines:
        m = block_re.match(line.strip())
        if m:
            idx = int(m.group(1))
            if idx in patched_blocks:
                out.append(blocks_to_line(idx, patched_blocks[idx]))
                continue
        out.append(line)
    return out


def main():
    parser = argparse.ArgumentParser(description="Modifica il credito in un dump NFC Flipper Zero.")
    parser.add_argument("file", help="File .nfc di input")
    parser.add_argument("centesimi", type=int, help="Nuovo saldo in centesimi (es. 2000 = €20.00)")
    parser.add_argument("--output", "-o", default=None,
                        help="File di output (default: sovrascrive l'input)")
    args = parser.parse_args()

    if not os.path.isfile(args.file):
        print(f"[!] File non trovato: {args.file}")
        sys.exit(1)

    if args.centesimi < 0 or args.centesimi > 0xFFFF:
        print(f"[!] Valore fuori range: {args.centesimi} (0–65535 centesimi)")
        sys.exit(1)

    lines, blocks = parse_nfc_file(args.file)
    cur_idx, prev_idx, cur_counter = decode_value_group(blocks)

    if cur_counter is None:
        print("[!] Nessun gruppo valore trovato nei blocchi 4/5/6.")
        sys.exit(1)

    # Stato attuale
    cur_block = blocks[cur_idx]
    cur_bal = (cur_block[6] << 8) | cur_block[5]
    prev_block = blocks[prev_idx]
    prev_bal = (prev_block[6] << 8) | prev_block[5]
    print(f"File           : {os.path.basename(args.file)}")
    print(f"Saldo attuale  : {cur_bal} cent (€{cur_bal/100:.2f})  [blocco {cur_idx}, cnt={cur_counter}]")
    print(f"Saldo precedente: {prev_bal} cent (€{prev_bal/100:.2f})  [blocco {prev_idx}]")
    print(f"Nuovo saldo    : {args.centesimi} cent (€{args.centesimi/100:.2f})")

    # Il nuovo contatore è il corrente +1 per due copie "attuali",
    # la terza copia diventa il blocco "precedente" con il vecchio saldo.
    new_counter = (cur_counter + 1) & 0xFF

    # Identifica i blocchi: 2 copie attuali + 1 copia precedente
    # Struttura: di norma i 3 blocchi sono [copia1_attuale, copia_precedente, copia2_attuale]
    # Determina quale blocco è "precedente" (contatore più basso)
    all_idxs = sorted(VALUE_BLOCKS)
    prev_idx_in_group = prev_idx

    patched = {}
    for idx in VALUE_BLOCKS:
        if idx == prev_idx_in_group:
            # Questo diventa il blocco "precedente": mantiene il saldo corrente (non il nuovo)
            patched[idx] = patch_block(blocks[idx], cur_bal, cur_counter)
        else:
            # Blocchi "attuali": nuovo saldo, nuovo contatore
            patched[idx] = patch_block(blocks[idx], args.centesimi, new_counter)

    out_path = args.output if args.output else args.file
    new_lines = rewrite_file(lines, patched)
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        f.writelines(new_lines)

    print(f"\n[OK] Scritto: {out_path}")
    print(f"     Blocchi aggiornati: {sorted(patched.keys())}")
    print(f"     Attuale (cnt={new_counter}): blocchi {[i for i in VALUE_BLOCKS if i != prev_idx_in_group]}")
    print(f"     Precedente (cnt={cur_counter}): blocco {prev_idx_in_group} (saldo €{cur_bal/100:.2f})")


if __name__ == "__main__":
    main()
