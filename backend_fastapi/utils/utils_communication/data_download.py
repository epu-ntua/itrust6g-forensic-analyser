import os
import logging

logger = logging.getLogger(__name__)

DATA_UNPROCESSED = os.environ.get("DATA_UNPROCESSED_PATH", "/app/DataUnprocessed")
# Sub-folder of DATA_UNPROCESSED with one folder per data type. Under wp4_grafana_data:
# based_test_data (the original sample set) or use_case_1_<attack> (one capture per attack).
TEST_DATA_FOLDER = os.environ.get("TEST_DATA_FOLDER", "wp4_grafana_data/based_test_data")
# Folder whose sub-folders can be chosen per case with ``local_data_folder``.
LOCAL_DATA_ROOT = "wp4_grafana_data"


def resolve_local_data_folder(local_data_folder: str = None) -> str:
    """
    The test data folder (relative to DATA_UNPROCESSED) for a case: TEST_DATA_FOLDER
    when ``local_data_folder`` is not given, else that sub-folder of LOCAL_DATA_ROOT
    (e.g. "use_case_1_sqli"). Raises ValueError for a name that is not a plain
    sub-folder name or does not exist.
    """
    if not local_data_folder:
        return TEST_DATA_FOLDER
    if local_data_folder != os.path.basename(local_data_folder) or local_data_folder in (".", ".."):
        raise ValueError(f"local_data_folder must be a folder name inside {LOCAL_DATA_ROOT}, "
                         f"got '{local_data_folder}'")
    folder = f"{LOCAL_DATA_ROOT}/{local_data_folder}"
    if not os.path.isdir(os.path.join(DATA_UNPROCESSED, folder)):
        available = sorted(d for d in os.listdir(os.path.join(DATA_UNPROCESSED, LOCAL_DATA_ROOT))
                           if os.path.isdir(os.path.join(DATA_UNPROCESSED, LOCAL_DATA_ROOT, d))) \
            if os.path.isdir(os.path.join(DATA_UNPROCESSED, LOCAL_DATA_ROOT)) else []
        raise ValueError(f"local_data_folder '{local_data_folder}' not found in {LOCAL_DATA_ROOT}. "
                         f"Available: {available}")
    return folder
