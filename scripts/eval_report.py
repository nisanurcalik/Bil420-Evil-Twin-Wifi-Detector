"""DB'den metrikleri hesaplayıp CSV/Markdown tablo üretir (README §7.3) — Faz 7.

Metrikler: detection rate, detection latency (median/p95), false alarms/hour,
auto-learn sayısı, ort. scan süresi (README §7.2).
"""

from __future__ import annotations

import argparse


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluation rapor üreticisi (Faz 7)")
    parser.add_argument("--db", default="evil_twin.db")
    parser.add_argument("--format", choices=["csv", "md"], default="md")
    args = parser.parse_args()
    raise NotImplementedError(
        f"eval_report Faz 7'de implemente edilecek (db={args.db}, format={args.format})"
    )


if __name__ == "__main__":
    main()
