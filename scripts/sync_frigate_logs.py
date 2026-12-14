"""Copy SigmaGen's Frigate log parsers into the backend.

The backend image cannot import SigmaGen (separate Docker build contexts), so the
parser modules are copied to backend_fastapi/utils/utils_frigate_logs/ with only
their package imports rewritten. Edit the parsers in sigmagen/sigmagen/logs/ and run

    python scripts/sync_frigate_logs.py

The backend test tests/test_frigate_logs_copy.py fails while the copy is out of date.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "sigmagen" / "sigmagen" / "logs"
TARGET = ROOT / "backend_fastapi" / "utils" / "utils_frigate_logs"
MODULES = ("base.py", "common.py", "nginx.py", "frigate_app.py", "go2rtc.py", "s6.py", "fields.py")
SOURCE_PACKAGE = "sigmagen.logs"
TARGET_PACKAGE = "utils.utils_frigate_logs"


def copied_text(source_text: str) -> str:
    """A module's text as it is in the backend copy."""
    return source_text.replace(f"from {SOURCE_PACKAGE}", f"from {TARGET_PACKAGE}")


def main() -> None:
    TARGET.mkdir(parents=True, exist_ok=True)
    for name in MODULES:
        text = copied_text((SOURCE / name).read_text(encoding="utf-8"))
        (TARGET / name).write_text(text, encoding="utf-8", newline="\n")
        print(f"copied {name}")


if __name__ == "__main__":
    main()
