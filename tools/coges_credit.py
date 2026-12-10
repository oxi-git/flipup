#!/usr/bin/env python3
"""
Editor del credito per dump NFC Coges MyKey (chip ST25TB / SRIX4K) del Flipper Zero.

A differenza del borsellino Mifare Classic, la MyKey memorizza il credito in
blocchi EEPROM *cifrati* e con checksum. La chiave di cifratura deriva da
UID * VENDOR * OTP. Questo tool porta fedelmente l'algoritmo del progetto MIKAI
(libmikai / mykey.c di Lilz) per:

  - decodificare il credito attuale e precedente da un dump .nfc;
  - impostare un nuovo credito ricalcolando checksum, cifratura e blocchi
    ridondanti/di storico, e riscrivere il dump .nfc.

I blocchi modificati (0x21/0x23/0x25/0x27 + storico 0x34-0x3C) stanno tutti nella
EEPROM scrivibile: NON tocca i contatori OTP (blocchi 5/6), quindi il dump
risultante è riscrivibile su carta con la funzione ST25TB del Flipper.

Uso:
  python coges_credit.py Coges.nfc                 # mostra il credito
  python coges_credit.py Coges.nfc --set 1000      # imposta 10,00 EUR (1000 cent)
  python coges_credit.py Coges.nfc --set 1000 -o out.nfc
  python coges_credit.py Coges.nfc --add 500       # aggiunge 5,00 EUR
  python coges_credit.py Coges.nfc --set 1000 --date 01/08/26

Riferimento: MIKAI (Lilz) — https://telegram.me/mikaidownload
"""

import sys
import os
import re
import argparse

M = 0xFFFFFFFF

# Blocchi noti (indici SRIX4K)
B_OTP     = 0x06
B_KEYID   = 0x07
B_OPCTR   = 0x12   # contatore operazioni (coppia ridondante con 0x16)
B_OPCTR2  = 0x16
B_VEND_A  = 0x18
B_VEND_B  = 0x19
B_CRED_A  = 0x21   # credito attuale (cifrato con key)
B_PREV_A  = 0x23   # credito precedente (solo checksum+encode)
B_CRED_B  = 0x25   # copia ridondante di 0x21
B_PREV_B  = 0x27   # copia ridondante di 0x23
B_HIST0   = 0x34   # storico transazioni 0x34..0x3B
B_TXPTR   = 0x3C   # puntatore transazione corrente
RESET18   = 0x8FCD0F48
RESET19   = 0xC0820007


# ─── Primitive crittografiche (port da mykey.c) ──────────────────────────────

def enc(b):
    """encodeDecodeBlock: permutazione XOR auto-inversa a 32 bit."""
    b &= M
    b ^= ((b & 0x00C00000) << 6 | (b & 0x0000C000) << 12 | (b & 0x000000C0) << 18 |
          (b & 0x000C0000) >> 6 | (b & 0x00030000) >> 12 | (b & 0x00000300) >> 6); b &= M
    b ^= ((b & 0x30000000) >> 6 | (b & 0x0C000000) >> 12 | (b & 0x03000000) >> 18 |
          (b & 0x00003000) << 6 | (b & 0x00000030) << 12 | (b & 0x0000000C) << 6); b &= M
    b ^= ((b & 0x00C00000) << 6 | (b & 0x0000C000) << 12 | (b & 0x000000C0) << 18 |
          (b & 0x000C0000) >> 6 | (b & 0x00030000) >> 12 | (b & 0x00000300) >> 6); b &= M
    return b


def block_checksum(block, block_num):
    """calculateBlockChecksum: checksum sulle 6 nibble basse, salvato nel byte alto."""
    checksum = (0xFF - block_num
                - (block & 0x0F) - (block >> 4 & 0x0F) - (block >> 8 & 0x0F)
                - (block >> 12 & 0x0F) - (block >> 16 & 0x0F) - (block >> 20 & 0x0F)) & 0xFF
    return (block & 0x00FFFFFF) | (checksum << 24)


# ─── Parsing / serializzazione dump .nfc ─────────────────────────────────────

def parse_nfc(path):
    """Ritorna (lines, blocks: dict[int,uint32], uid: uint64)."""
    lines, blocks, uid = [], {}, None
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            lines.append(line)
            s = line.strip()
            if s.startswith("UID:"):
                bs = [int(x, 16) for x in s.split(":", 1)[1].split()]
                uid = 0
                for x in bs:
                    uid = (uid << 8) | x
            elif s.startswith("Block "):
                head, _, data = s.partition(":")
                idx = int(head.split()[1])
                bs = [int(x, 16) for x in data.split()]
                if len(bs) == 4:
                    blocks[idx] = (bs[0] << 24) | (bs[1] << 16) | (bs[2] << 8) | bs[3]
    if uid is None:
        raise ValueError("UID non trovato nel dump")
    return lines, blocks, uid


def block_to_bytes(v):
    return f"{(v >> 24) & 0xFF:02X} {(v >> 16) & 0xFF:02X} {(v >> 8) & 0xFF:02X} {v & 0xFF:02X}"


def write_nfc(lines, blocks, out_path):
    block_re = re.compile(r"^Block (\d+):")
    out = []
    for line in lines:
        m = block_re.match(line.strip())
        if m and int(m.group(1)) in blocks:
            idx = int(m.group(1))
            out.append(f"Block {idx}: {block_to_bytes(blocks[idx])}\n")
        else:
            out.append(line)
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        f.writelines(out)


# ─── Modello MyKey ───────────────────────────────────────────────────────────

class MyKey:
    def __init__(self, blocks, uid):
        self.b = dict(blocks)
        self.uid = uid
        self.key = self._encryption_key()

    def _encryption_key(self):
        # OTP: full byteswap of block 6, then two's-complement negate.
        # (mikai's source omits parens so C precedence makes it swap only the
        #  outer bytes; the correct behaviour, verified against real cards, is a
        #  FULL byteswap — otherwise the credit block checksum never validates.)
        b6 = self.b[B_OTP]
        rev = ((b6 << 24) | ((b6 & 0x0000FF00) << 8) | ((b6 & 0x00FF0000) >> 8) | (b6 >> 24)) & M
        otp = (~rev + 1) & M
        # VENDOR: dai blocchi 0x18/0x19 decodificati
        v18 = enc(self.b[B_VEND_A])
        v19 = enc(self.b[B_VEND_B])
        vendor = ((v18 << 16) | (v19 & 0x0000FFFF)) + 1
        vendor &= M
        return (self.uid * vendor * otp) & M

    def is_reset(self):
        return self.b[B_VEND_A] == RESET18 and self.b[B_VEND_B] == RESET19

    def check_lock_id(self):
        cc = enc(self.b[B_CRED_A] ^ self.key)
        checksum = cc >> 24
        recalced = block_checksum(cc, B_CRED_A) >> 24
        return (self.b[0x05] & 0xFF) == 0x7F and checksum != recalced

    def current_credit(self):
        return enc(self.b[B_CRED_A] ^ self.key) & 0xFFFF

    def previous_credit(self):
        return enc(self.b[B_PREV_A]) & 0xFFFF

    def _tx_offset(self):
        b3c = self.b[B_TXPTR]
        if b3c == 0xFFFFFFFF:
            return 0x07
        cur = enc(b3c ^ (self.b[B_KEYID] & 0x00FFFFFF))
        if (cur & 0xFF) > 0x07:   # replica precedenza originale: current & (0x00FF0000>>16)
            return 0x07
        return (cur >> 16) & 0xFF   # la funzione originale ritorna uint8_t

    def add_cents(self, cents, day, month, year):
        if self.check_lock_id():
            raise RuntimeError("chiave protetta da lock id: impossibile ricaricare")
        if self.is_reset():
            raise RuntimeError("MyKey non associata ad alcun vendor (reset)")
        if self.b[B_OTP] == 0:
            raise RuntimeError("MyKey non associata ad alcun vendor (OTP=0)")

        actual = self.current_credit()
        prev = actual
        current = self._tx_offset()

        while True:
            prev = actual
            if cents // 200 > 0:
                cents -= 200; actual += 200
            elif cents // 100 > 0:
                cents -= 100; actual += 100
            elif cents // 50 > 0:
                cents -= 50; actual += 50
            elif cents // 20 > 0:
                cents -= 20; actual += 20
            elif cents // 10 > 0:
                cents -= 10; actual += 10
            elif cents // 5 > 0:
                cents -= 5; actual += 5
            else:
                actual += cents; cents = 0
            actual &= 0xFFFF
            current = 0 if current == 7 else current + 1
            hist = (day << 27 | month << 23 | year << 16 | actual) & M
            self.b[B_HIST0 + current] = hist
            if cents <= 0:
                break

        # 0x21 / 0x25 (attuale, cifrato con key)
        for blk in (B_CRED_A, B_CRED_B):
            v = block_checksum(actual, blk)
            v = enc(v) ^ self.key
            self.b[blk] = v & M
        # 0x23 / 0x27 (precedente, solo checksum + encode)
        for blk in (B_PREV_A, B_PREV_B):
            v = block_checksum(prev, blk)
            self.b[blk] = enc(v) & M
        # 0x3C puntatore transazione
        v = block_checksum((current << 16) & M, B_TXPTR)
        v = enc(v) ^ (self.b[B_KEYID] & 0x00FFFFFF)
        self.b[B_TXPTR] = v & M
        # Contatore operazioni: NON lo avanziamo (mikai non lo fa; lupettohf sì ma
        # lascia checksum invalido e desincronizza la coppia — bug). Normalizziamo
        # solo 0x12 = copia ridondante 0x16 (mai scritta) con checksum valido:
        # no-op su carte sane, riparazione su carte lasciate incoerenti da build
        # buggate precedenti.
        opcount = self.b[B_OPCTR2] & 0x00FFFFFF
        self.b[B_OPCTR] = block_checksum(opcount, B_OPCTR)

    def set_cents(self, cents, day, month, year):
        # Reset credito attuale e storico, poi ricarica (come MyKeySetCents)
        v = block_checksum(0, B_CRED_A)
        self.b[B_CRED_A] = enc(v) ^ self.key
        for i in range(B_HIST0, B_TXPTR + 1):   # 0x34..0x3C
            self.b[i] = 0xFFFFFFFF
        self.add_cents(cents, day, month, year)


# ─── CLI ─────────────────────────────────────────────────────────────────────

def eur(c):
    return f"{c/100:.2f} EUR"


def parse_date(s):
    m = re.match(r"^(\d{1,2})/(\d{1,2})/(\d{2,4})$", s)
    if not m:
        raise argparse.ArgumentTypeError("formato data: GG/MM/AA")
    d, mo, y = int(m.group(1)), int(m.group(2)), int(m.group(3))
    return d, mo, y % 100


def main():
    ap = argparse.ArgumentParser(description="Editor credito Coges MyKey (ST25TB/SRIX4K).")
    ap.add_argument("file", help="dump .nfc")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--set", type=int, metavar="CENT", help="imposta il credito (centesimi)")
    g.add_argument("--add", type=int, metavar="CENT", help="aggiunge credito (centesimi)")
    ap.add_argument("-o", "--output", help="file di output (default: sovrascrive)")
    ap.add_argument("--date", type=parse_date, default=(1, 1, 25),
                    help="data transazione GG/MM/AA (default 01/01/25)")
    args = ap.parse_args()

    if not os.path.isfile(args.file):
        print(f"[!] File non trovato: {args.file}"); sys.exit(1)

    lines, blocks, uid = parse_nfc(args.file)
    mk = MyKey(blocks, uid)

    print(f"File            : {os.path.basename(args.file)}")
    print(f"UID             : {uid:016X}")
    print(f"Encryption key  : {mk.key:08X}   (reset={mk.is_reset()}, lock_id={mk.check_lock_id()})")
    print(f"Credito attuale : {eur(mk.current_credit())}")
    print(f"Credito prec.   : {eur(mk.previous_credit())}")

    target = args.set if args.set is not None else args.add
    if target is None:
        return 0

    if target < 0 or target > 0xFFFF:
        print(f"[!] Valore fuori range: {target} (0..65535 cent)"); sys.exit(1)
    if target % 5 != 0:
        print(f"[!] Attenzione: {target} cent non e' multiplo di 5; il resto <5c viene perso.")

    d, mo, y = args.date
    try:
        if args.set is not None:
            mk.set_cents(target, d, mo, y)
        else:
            mk.add_cents(target, d, mo, y)
    except RuntimeError as e:
        print(f"[!] {e}"); sys.exit(1)

    out = args.output or args.file
    write_nfc(lines, mk.b, out)
    print(f"\n[OK] Nuovo credito : {eur(mk.current_credit())}  (prec. {eur(mk.previous_credit())})")
    print(f"     Scritto       : {out}")
    print(f"     Blocchi        : 0x21,0x23,0x25,0x27,0x34-0x3C (EEPROM scrivibile, OTP intatto)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
