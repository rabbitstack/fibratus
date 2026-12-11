"""Tests for the health supervision scenarios, run against a fake sensor."""

import http.server
import json
import tempfile
import threading
import unittest
from pathlib import Path

from systest import SystemTestError, summary
from systest.health import (
    KERNEL_TRACE,
    USER_TRACE,
    AllComponentsHealthy,
    Context,
    HealthClient,
    PersistentTamperingRestartsTheService,
    SessionStatsExposed,
    StoppedSessionIsRestarted,
    parse_health,
    parse_pid,
    parse_sessions,
    run_all,
)
from systest.config import KERNEL_SESSION, USER_SESSION
from systest.logs import LogReader

SESSION_WATCHDOG = {USER_SESSION: USER_TRACE, KERNEL_SESSION: KERNEL_TRACE}

SC_QUERYEX = """
SERVICE_NAME: Fibratus
        TYPE               : 10  WIN32_OWN_PROCESS
        STATE              : 4  RUNNING
        WIN32_EXIT_CODE    : 0  (0x0)
        PID                : 4242
        FLAGS              :
"""


def report(name, state="healthy", restarts=0, reason=""):
    return {"id": 1, "name": name, "state": state, "healthy": state in ("healthy", "starting"),
            "reason": reason, "restarts": restarts}


class FakeSensor:
    """Plays the sensor and its supervisor. It reacts to the attacker the way
    the real one does: it logs the stopped session, restarts it and, past the
    restart budget, exits and is replaced by the service manager."""

    def __init__(self, log_path: Path, budget: int = 5, restart_in_place: bool = True, records: int = 10):
        self.log_path = log_path
        self.budget = budget
        self.restart_in_place = restart_in_place
        self.pid = 100
        self.running = {USER_SESSION: True, KERNEL_SESSION: True}
        self.restarts = {USER_TRACE: 0, KERNEL_TRACE: 0}
        self.records = records
        self.sessions_override = None
        self.components = ["pipeline", USER_TRACE, KERNEL_TRACE]

    def write(self, line):
        with self.log_path.open("a", encoding="utf-8") as f:
            f.write(f'time="2026-12-11T10:00:00Z" level=warning msg="{line}"\n')

    def variables(self):
        self.records += 5
        sessions = self.sessions_override if self.sessions_override is not None else {
            "kernel": {"events": self.records, "events.lost": 0, "buffers.lost": 0, "buffers": 64,
                       "buffers.free": 60},
            "user": {"events": 1, "events.lost": 0, "buffers.lost": 0, "buffers": 64, "buffers.free": 64},
        }
        health = [report(c, restarts=self.restarts.get(c, 0)) for c in self.components]
        return {"health": health, "probe": {"traces": sessions}}

    # Host
    def stop_session(self, name):
        if not self.running[name]:
            raise SystemTestError("not running")
        w = SESSION_WATCHDOG[name]
        self.write(f"health: {w} transitioned from healthy to suspect. no heartbeat for 1s (limit 3m0s); source stopped (1/3)")
        if sum(self.restarts.values()) >= self.budget:
            self.write(f"{w} is unrecoverable, exiting for the service manager to restart: restart budget exhausted")
            self.pid += 1
            self.restarts = {USER_TRACE: 0, KERNEL_TRACE: 0}
            return
        self.restarts[w] += 1
        self.write(f"health: restarting {w}")
        if not self.restart_in_place:
            self.pid += 1

    def session_running(self, name):
        return self.running[name]

    def service_pid(self, name="Fibratus"):
        return self.pid


class FakeClient(HealthClient):
    def __init__(self, sensor):
        super().__init__("http://unused")
        self.sensor = sensor

    def variables(self):
        return self.sensor.variables()


class ParseTest(unittest.TestCase):
    def test_health(self):
        w = parse_health({"health": [report(KERNEL_TRACE, "degraded", 2, "source stopped")]})
        self.assertEqual(w[KERNEL_TRACE].state, "degraded")
        self.assertEqual(w[KERNEL_TRACE].restarts, 2)
        self.assertFalse(w[KERNEL_TRACE].healthy)
        self.assertEqual(w[KERNEL_TRACE].reason, "source stopped")

    def test_health_missing(self):
        self.assertEqual(parse_health({}), {})
        self.assertEqual(parse_health({"health": None}), {})

    def test_sessions(self):
        self.assertEqual(parse_sessions({"probe": {"traces": {"kernel": {"events": 3}}}}),
                         {"kernel": {"events": 3}})
        self.assertEqual(parse_sessions({}), {})

    def test_pid(self):
        self.assertEqual(parse_pid(SC_QUERYEX), 4242)
        self.assertIsNone(parse_pid("[SC] EnumQueryServicesStatus:OpenService FAILED 1060"))


class HealthClientTest(unittest.TestCase):
    def test_reads_the_expvars_over_http(self):
        body = json.dumps({"health": [report("pipeline")]}).encode()

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)

        client = HealthClient(f"http://127.0.0.1:{srv.server_port}/debug/vars")
        self.assertEqual(client.watchdogs()["pipeline"].state, "healthy")

    def test_unreachable_sensor_has_no_reports(self):
        client = HealthClient("http://127.0.0.1:9/debug/vars", timeout=0.5)
        self.assertEqual(client.watchdogs(), {})
        self.assertEqual(client.sessions(), {})


class ScenarioTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.log_path = Path(tmp.name) / "fibratus.log"
        self.log_path.write_text("", encoding="utf-8")

    def ctx(self, sensor):
        return Context(client=FakeClient(sensor), host=sensor, log=LogReader(self.log_path),
                       timeout=0.3, fatal_timeout=1.0, interval=0.01)

    def test_all_components_healthy(self):
        sensor = FakeSensor(self.log_path)
        self.assertIn("healthy", AllComponentsHealthy("healthy").run(self.ctx(sensor)))

    def test_unsupervised_component_fails(self):
        sensor = FakeSensor(self.log_path)
        sensor.components = ["pipeline", USER_TRACE]
        with self.assertRaisesRegex(SystemTestError, "kernel-trace to be healthy"):
            AllComponentsHealthy("healthy").run(self.ctx(sensor))

    def test_session_stats(self):
        sensor = FakeSensor(self.log_path)
        self.assertIn("kernel events=", SessionStatsExposed("stats").run(self.ctx(sensor)))

    def test_session_stats_missing_field(self):
        sensor = FakeSensor(self.log_path)
        sensor.sessions_override = {"kernel": {"events": 1}, "user": {"events": 1}}
        with self.assertRaisesRegex(SystemTestError, "lack 'events.lost'"):
            SessionStatsExposed("stats").run(self.ctx(sensor))

    def test_stopped_sessions_are_restarted(self):
        for sessions in [(USER_SESSION,), (KERNEL_SESSION,), (USER_SESSION, KERNEL_SESSION)]:
            with self.subTest(sessions=sessions):
                sensor = FakeSensor(self.log_path)
                detail = StoppedSessionIsRestarted("restart", sessions).run(self.ctx(sensor))
                self.assertIn("restarted in", detail)
                for s in sessions:
                    self.assertEqual(sensor.restarts[SESSION_WATCHDOG[s]], 1)

    def test_session_never_restarted(self):
        sensor = FakeSensor(self.log_path, budget=0)
        sensor.pid = 100
        with self.assertRaisesRegex(SystemTestError, "timed out"):
            StoppedSessionIsRestarted("restart", (USER_SESSION,)).run(self.ctx(sensor))

    def test_replaced_process_is_not_a_restart_in_place(self):
        sensor = FakeSensor(self.log_path, restart_in_place=False)
        with self.assertRaisesRegex(SystemTestError, "restarted in place"):
            StoppedSessionIsRestarted("restart", (KERNEL_SESSION,)).run(self.ctx(sensor))

    def test_persistent_tampering_replaces_the_sensor(self):
        sensor = FakeSensor(self.log_path, budget=3)
        detail = PersistentTamperingRestartsTheService("fatal", KERNEL_SESSION).run(self.ctx(sensor))
        self.assertIn("stopped the session 4 times", detail)
        self.assertEqual(sensor.pid, 101)

    def test_run_all_continues_after_a_failure(self):
        sensor = FakeSensor(self.log_path)
        sensor.sessions_override = {}
        results = run_all([SessionStatsExposed("stats"), AllComponentsHealthy("healthy")], self.ctx(sensor))
        self.assertEqual([r.passed for r in results], [False, True])
        self.assertIn("no statistics", results[0].detail)
        text = summary.render_health_text(results)
        self.assertIn("1 of 2 scenarios passed", text)
        self.assertIn("FAILED", text)
        self.assertIn("| healthy | ✅ passed", summary.render_health_markdown(results))


if __name__ == "__main__":
    unittest.main()
