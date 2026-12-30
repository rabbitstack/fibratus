"""Verifies that the YARA scanner program runs and that its matches become alerts.

The scanner is disabled by default, so the check enables it in the config file
and puts the previous config back at the end.
"""

import logging
import subprocess
import tempfile
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

from . import SystemTestError, service
from .config import (
    ALERT_TIMEOUT,
    CONFIG_FILE,
    HEALTH_TIMEOUT,
    LOG_FILE,
    SERVICE_NAME,
    SERVICE_START_TIMEOUT,
)
from .health import HealthClient
from .logs import LogReader

log = logging.getLogger(__name__)

WATCHDOG = "yara-scanner"
ALERT_TITLE = "File Threat Detected"
RULE_NAME = "FibratusSystemTest"

CONFIG = """\
yara:
  enabled: true
  rule:
    strings:
      - namespace: test
        string: |
          rule {rule} {{
            strings:
              $marker = "{marker}"
            condition:
              $marker
          }}
"""


def restart_service() -> None:
    subprocess.run(["sc.exe", "stop", SERVICE_NAME], capture_output=True, check=False)
    deadline = time.monotonic() + SERVICE_START_TIMEOUT
    while service.query_state(SERVICE_NAME) != "STOPPED":
        if time.monotonic() >= deadline:
            raise SystemTestError(f"service {SERVICE_NAME} didn't stop within {SERVICE_START_TIMEOUT:.0f}s")
        time.sleep(1)
    subprocess.run(["sc.exe", "start", SERVICE_NAME], capture_output=True, check=False)
    service.wait_until_running(SERVICE_NAME, SERVICE_START_TIMEOUT)


@contextmanager
def config_file(content: str, path: Path):
    """Replaces the config file and restores the previous state at the end."""
    previous = path.read_bytes() if path.exists() else None
    path.write_text(content, encoding="utf-8")
    try:
        yield
    finally:
        if previous is None:
            path.unlink()
        else:
            path.write_bytes(previous)


def wait_until_scanning(client: HealthClient, timeout: float = HEALTH_TIMEOUT, interval: float = 1.0) -> None:
    """Waits until the scanner runs and has the rule."""
    deadline = time.monotonic() + timeout
    state = None
    while time.monotonic() < deadline:
        state = client.watchdogs().get(WATCHDOG)
        if state and state.healthy and client.variables().get("yara.rules.in.compiler") == 1:
            return
        time.sleep(interval)
    raise SystemTestError(f"the YARA scanner didn't start within {timeout:.0f}s. Last state: {state}")


def wait_for_match(
    marker: str, log_reader: LogReader, directory: Path, timeout: float = ALERT_TIMEOUT, interval: float = 1.0
) -> None:
    """Drops a file with the marker and waits for the alert that names the rule."""
    since = log_reader.mark()
    # never executed, the extension makes the sensor scan the file
    (directory / f"{uuid.uuid4()}.exe").write_text(marker, encoding="ascii")
    deadline = time.monotonic() + timeout
    while True:
        if any(a.title == ALERT_TITLE and RULE_NAME in a.line for a in log_reader.alerts_since(since)):
            return
        if time.monotonic() >= deadline:
            raise SystemTestError(f"no alert for the YARA rule within {timeout:.0f}s")
        time.sleep(interval)


def check() -> None:
    marker = f"fibratus-{uuid.uuid4()}"
    try:
        with config_file(CONFIG.format(rule=RULE_NAME, marker=marker), Path(CONFIG_FILE)):
            restart_service()
            wait_until_scanning(HealthClient())
            with tempfile.TemporaryDirectory() as directory:
                wait_for_match(marker, LogReader(LOG_FILE), Path(directory))
            log.info("the YARA scanner found the file and the alert was sent")
    finally:
        # the next checks expect the default config
        restart_service()
