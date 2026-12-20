"""Online SQLite WAL backup utility with integrity check, checkpoint, and retention pruning."""

from __future__ import annotations

import argparse
import json
from datetime import UTC, datetime
from pathlib import Path

from hub.db import Database


def run_backup(
    *,
    db_path: Path,
    out_dir: Path,
    keep: int = 14,
    checkpoint: bool = True,
) -> dict[str, object]:
    if not db_path.exists():
        raise FileNotFoundError(f"Source database does not exist: {db_path}")

    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    dest = out_dir / f"hub-{stamp}.db"

    db = Database(db_path)
    result = db.backup_to(dest, checkpoint=checkpoint)

    pruned: list[str] = []
    if keep > 0:
        backups = sorted(out_dir.glob("hub-*.db"), key=lambda p: p.name, reverse=True)
        for old in backups[keep:]:
            old.unlink(missing_ok=True)
            pruned.append(str(old))

    result["pruned"] = pruned
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description="Create an online SQLite WAL backup of hub.db.")
    parser.add_argument("--db", type=Path, default=Path("./data/hub.db"), help="Path to source hub.db")
    parser.add_argument(
        "--out", type=Path, default=Path("./data/backups"), help="Output directory for backups"
    )
    parser.add_argument("--keep", type=int, default=14, help="Number of most recent backups to keep")
    parser.add_argument(
        "--no-checkpoint",
        action="store_true",
        help="Skip PRAGMA wal_checkpoint(TRUNCATE) after backup",
    )
    args = parser.parse_args()
    summary = run_backup(
        db_path=args.db,
        out_dir=args.out,
        keep=args.keep,
        checkpoint=not args.no_checkpoint,
    )
    print(json.dumps(summary, ensure_ascii=False))


if __name__ == "__main__":
    main()
