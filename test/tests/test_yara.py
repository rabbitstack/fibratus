"""Tests for the check of the YARA scanner."""

import tempfile
import threading
import time
import unittest
from pathlib import Path

from systest import SystemTestError, yara
from systest.health import Watchdog
from systest.logs import LogReader


class FakeClient:
    """Reports the given states one after the other."""

    def __init__(self, *states):
        self.states = list(states)

    def watchdogs(self):
        state = self.states[0]
        if len(self.states) > 1:
            self.states.pop(0)
        if state is None:
            return {}
        return {yara.WATCHDOG: Watchdog(yara.WATCHDOG, "", state, "", 0)}

    def variables(self):
        return {"yara.rules.in.compiler": 1}


class YaraTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.config = self.dir / "fibratus.yml"
        self.logfile = self.dir / "fibratus.log"

    def test_restores_the_config_file(self):
        self.config.write_text("a: b\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            with yara.config_file("yara:\n", self.config):
                self.assertEqual(self.config.read_text(encoding="utf-8"), "yara:\n")
                raise ValueError
        self.assertEqual(self.config.read_text(encoding="utf-8"), "a: b\n")

    def test_removes_the_config_file_if_there_was_none(self):
        with yara.config_file("yara:\n", self.config):
            self.assertTrue(self.config.exists())
        self.assertFalse(self.config.exists())

    def test_waits_for_the_scanner(self):
        yara.wait_until_scanning(FakeClient(None, False, True), timeout=5, interval=0.01)
        with self.assertRaises(SystemTestError):
            yara.wait_until_scanning(FakeClient(False), timeout=0.05, interval=0.01)

    def alert(self, rule):
        def write():
            time.sleep(0.05)
            with self.logfile.open("a", encoding="utf-8") as f:
                f.write(f"level=info msg=sending alert: [{yara.ALERT_TITLE}]. Text: Threat detected {rule} Event: e\n")

        thread = threading.Thread(target=write)
        thread.start()
        self.addCleanup(thread.join)

    def test_needs_an_alert_for_the_rule(self):
        self.alert(yara.RULE_NAME)
        yara.wait_for_match("marker", LogReader(self.logfile), self.dir, timeout=5, interval=0.01)
        self.alert("Other")
        with self.assertRaises(SystemTestError):
            yara.wait_for_match("marker", LogReader(self.logfile), self.dir, timeout=0.3, interval=0.01)


if __name__ == "__main__":
    unittest.main()
