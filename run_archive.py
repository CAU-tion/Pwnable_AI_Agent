"""Archive one run's existing files without opening or executing scripts."""

from __future__ import annotations

import argparse
import json
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4


ARCHIVE_ROOT = Path(__file__).resolve().parent / "logs" / "runs"
RESERVED_NAMES = {"analysis.md", "execution.log", "flag.txt", "result.json"}


def archive_run(
    analysis: Path,
    artifacts: list[Path],
    execution_log: Path | None = None,
    flag_file: Path | None = None,
    execution_status: str = "not_recorded",
    archive_root: Path = ARCHIVE_ROOT,
) -> Path:
    if not analysis.is_file():
        raise ValueError(f"Analysis file not found: {analysis}")
    report = analysis.read_text(encoding="utf-8-sig")
    if not report.strip():
        raise ValueError("The analysis file is empty.")
    if execution_status == "not_run" and (execution_log is not None or flag_file is not None):
        raise ValueError("Choose a different status when supplying an execution log or flag.")

    copies = {}
    names = set(RESERVED_NAMES)
    for source in artifacts:
        name_key = source.name.casefold()
        if name_key in names:
            raise ValueError(f"Duplicate or reserved archive filename: {source.name}")
        names.add(name_key)
        copies[source.name] = source
    if execution_log is not None:
        copies["execution.log"] = execution_log
    if flag_file is not None:
        copies["flag.txt"] = flag_file
    for source in copies.values():
        if not source.is_file():
            raise ValueError(f"Input file not found: {source}")

    archive_root = archive_root.resolve()
    archive_root.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)
    run_id = f"{now:%Y%m%dT%H%M%SZ}-{uuid4().hex}"
    destination = archive_root / run_id
    with tempfile.TemporaryDirectory(prefix=".archive-", dir=archive_root) as temp_dir:
        staging = Path(temp_dir) / run_id
        staging.mkdir()
        (staging / "analysis.md").write_text(report, encoding="utf-8")
        for name, source in copies.items():
            shutil.copyfile(source, staging / name)
        result = {
            "run_id": run_id,
            "archived_at_utc": now.isoformat(),
            "analysis": "analysis.md",
            "artifacts": [source.name for source in artifacts],
            "execution": {
                "reported_status": execution_status,
                "log": "execution.log" if execution_log is not None else None,
                "flag": "flag.txt" if flag_file is not None else None,
            },
        }
        (staging / "result.json").write_text(
            json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        staging.rename(destination)
    return destination


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--analysis", required=True, type=Path, help="Existing UTF-8 analysis report")
    parser.add_argument("--artifact", action="append", default=[], type=Path, help="Existing file to copy, repeatable")
    parser.add_argument("--execution-log", type=Path, help="Existing execution log to copy")
    parser.add_argument("--flag-file", type=Path, help="Existing flag record to copy")
    parser.add_argument(
        "--status",
        choices=("not_recorded", "not_run", "completed", "failed"),
        default="not_recorded",
        help="User-reported execution status (default: not_recorded)",
    )
    args = parser.parse_args()
    try:
        folder = archive_run(args.analysis, args.artifact, args.execution_log, args.flag_file, args.status)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(folder)


if __name__ == "__main__":
    main()
