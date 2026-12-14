from typing import Dict

from utils.utils_general.case_management import update_case_info, utc_now


def save_dpi_link_to_case(case_name: str, attack_counts: Dict[str, int]) -> None:
    """Write DPI Elasticsearch reference fields into the case's "dpi_analysis" section."""
    def _set(case_data):
        case_data["dpi_analysis"] = {
            "es_index": "dpi-data",
            "case_tag": case_name,
            "attack_types": attack_counts,
            "total_doc_count": sum(attack_counts.values()),
            "indexed_at": utc_now(),
        }

    update_case_info(case_name, _set)
