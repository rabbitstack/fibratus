"""Helpers and scenarios for the Fibratus system tests.

The system tests exercise the whole sensor as an end user would: the MSI package is
installed, the Windows service is started, and a couple of detection rules are fired
by performing real actions on the host. The outcome is verified by inspecting the
"sending alert" lines Fibratus writes to its log file.

The health scenarios play an attacker blinding the sensor, for example by stopping
its ETW sessions, and verify through the health expvar and the log that the
supervisor restarts them, and that the service manager replaces a sensor that
can't recover.

Only the Python standard library is used so the tests run on a vanilla CI runner.
"""


class SystemTestError(Exception):
    """Raised when a system test step fails."""
