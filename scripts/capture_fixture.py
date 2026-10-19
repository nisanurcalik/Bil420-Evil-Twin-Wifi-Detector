"""Gerçek tarama çıktısını anonimleştirip test fixture kaydeder (README §7.3) — Faz 2+.

BSSID'ler maskelenir / anonimleştirilir, mock scanner'ın okuyabileceği JSON
biçiminde yazılır (bkz. tests/fixtures/sample_scan.json).
"""

from __future__ import annotations

import argparse


def main() -> None:
    parser = argparse.ArgumentParser(description="Tarama fixture yakalayıcı (Faz 2+)")
    parser.add_argument("--out", required=True, help="Çıktı JSON yolu")
    args = parser.parse_args()
    raise NotImplementedError(
        f"capture_fixture Faz 2+'da implemente edilecek (out={args.out})"
    )


if __name__ == "__main__":
    main()
