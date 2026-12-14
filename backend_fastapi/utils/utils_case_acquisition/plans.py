"""
Where each data-type folder of a new case comes from, per source: one plan per
``source`` of /func/trigger_case (and of the RabbitMQ consumer). A plan is a list of
steps run in order by acquire.acquire_case; each step names a provider in
utils_communication/case_data_providers.py.

To add a source, add a plan here (and its name to case_management's SOURCE_* /
the callers that accept it). To change where one folder comes from, change a step.

    manual         every folder of the test set              (origin "test" only)
    future-proper  siem/                                      (SIEM API)
    use-case-1-v1  siem/ (skipped if the SIEM is not configured)
                   + every folder of the test set; for "doa" cases without stix/,
                     which comes from the queue message instead
    aite           siem/ (skipped if the SIEM is not configured)
                   + every folder of the test set
                   + aite/: the AITE queue message, saved as it is
"""

from dataclasses import dataclass, field
from typing import Optional, Tuple

from utils.utils_general.case_management import (
    SOURCE_AITE, SOURCE_MANUAL, SOURCE_SIEM, SOURCE_USE_CASE_1_V1,
)

# Providers (names used by acquire.py)
TEST_SET = "test_set"          # copy_test_set: the folders of a test data set
SIEM = "siem"                  # fetch_siem: SIEM_QUERIES -> siem/<name>.json
MESSAGE_STIX = "message_stix"  # write_message_stix: the queue message's STIX -> stix/
MESSAGE_RAW = "message_raw"    # write_message_raw: the queue message as it is -> aite/


@dataclass(frozen=True)
class Step:
    provider: str
    # Origins allowed to use this step (None: any); others fail acquisition.
    origins: Optional[Tuple[str, ...]] = None
    # SIEM: do nothing (and note it) when no SIEM is configured, instead of failing.
    optional_if_unconfigured: bool = False
    # Test set: groups not copied for these origins, as {origin: (groups...)}.
    exclude_for_origins: dict = field(default_factory=dict)
    # Run only when the case comes with a queue message.
    only_with_message: bool = False


@dataclass(frozen=True)
class Plan:
    steps: Tuple[Step, ...]
    # Record where each part came from in pipeline_status["acquisition"]["details"].
    details: bool = False


PLANS = {
    SOURCE_MANUAL: Plan(steps=(
        Step(TEST_SET, origins=("test",)),
    )),
    SOURCE_SIEM: Plan(steps=(
        Step(SIEM),
    )),
    SOURCE_USE_CASE_1_V1: Plan(details=True, steps=(
        Step(SIEM, optional_if_unconfigured=True),
        Step(TEST_SET, exclude_for_origins={"doa": ("stix",)}),
        Step(MESSAGE_STIX, only_with_message=True),
    )),
    SOURCE_AITE: Plan(details=True, steps=(
        Step(SIEM, optional_if_unconfigured=True),
        Step(TEST_SET),
        Step(MESSAGE_RAW, only_with_message=True),
    )),
}
