"""The backend's Frigate log parsers (utils/utils_frigate_logs) are a copy of SigmaGen's
(sigmagen/sigmagen/logs): the same modules, only the package imports differ. Run
``python scripts/sync_frigate_logs.py`` when this fails."""
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SOURCE = REPO / "sigmagen" / "sigmagen" / "logs"
COPY = Path(__file__).resolve().parents[1] / "utils" / "utils_frigate_logs"
MODULES = ("base.py", "common.py", "nginx.py", "frigate_app.py", "go2rtc.py", "s6.py", "fields.py")


@pytest.mark.skipif(not SOURCE.is_dir(), reason="SigmaGen sources not available (e.g. in the backend image)")
@pytest.mark.parametrize("name", MODULES)
def test_copy_matches_sigmagen(name):
    source = (SOURCE / name).read_text(encoding="utf-8").replace("from sigmagen.logs", "from utils.utils_frigate_logs")
    assert (COPY / name).read_text(encoding="utf-8") == source, (
        f"{name} differs from SigmaGen's: run python scripts/sync_frigate_logs.py")


def test_copy_parses_a_line():
    from utils.utils_frigate_logs import parse_line
    line = ('10.244.78.155 - - [21/Oct/2026:11:06:17 +0000] "POST /api/login HTTP/1.1" 422 175 '
            '"-" "Mozilla/5.0 (Hydra)" "10.244.52.64"')
    event = parse_line(line)
    assert event["log_type"] == "nginx_access" and event["c-ip"] == "10.244.52.64"
