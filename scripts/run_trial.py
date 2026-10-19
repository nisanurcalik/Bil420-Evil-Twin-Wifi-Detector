"""Evaluation senaryosu başlat/bitir, event işaretle (README §7.3) — Faz 7.

Kullanım (planlanan):
    python scripts/run_trial.py --scenario S1 --event hotspot_on
"""

from __future__ import annotations

import argparse


def main() -> None:
    parser = argparse.ArgumentParser(description="Trial event işaretleyici (Faz 7)")
    parser.add_argument("--scenario", required=True, help="Senaryo ID (örn. S1)")
    parser.add_argument(
        "--event",
        required=True,
        choices=["start", "hotspot_on", "hotspot_off", "end"],
    )
    args = parser.parse_args()
    raise NotImplementedError(
        f"run_trial Faz 7'de implemente edilecek (scenario={args.scenario}, event={args.event})"
    )


if __name__ == "__main__":
    main()
