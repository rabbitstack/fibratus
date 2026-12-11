"""Scenarios that tamper with the sensor and verify that the health supervisor
detects it and recovers.

The sensor publishes the state of every supervised component under the health
expvar, and the ETW session statistics under probe.traces. The scenarios act
like an attacker blinding the sensor, for example by stopping its ETW sessions
with logman, and then follow the supervisor through the expvars and the log.
"""

import json
import logging
import re
import subprocess
import time
import urllib.error
import urllib.request
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Callable

from . import SystemTestError
from .config import (
    FATAL_EXIT_TIMEOUT,
    HEALTH_TIMEOUT,
    KERNEL_SESSION,
    SERVICE_NAME,
    STATS_URL,
    USER_SESSION,
)
from .logs import LogReader

log = logging.getLogger(__name__)

PIPELINE = "pipeline"
USER_TRACE = "user-trace"
KERNEL_TRACE = "kernel-trace"
COMPONENTS = (PIPELINE, USER_TRACE, KERNEL_TRACE)

# the watchdog that supervises each ETW session
SESSION_WATCHDOGS = {USER_SESSION: USER_TRACE, KERNEL_SESSION: KERNEL_TRACE}


@dataclass(frozen=True)
class Watchdog:
    """The supervisor's report on one component."""

    name: str
    state: str
    healthy: bool
    reason: str
    restarts: int


def parse_health(variables: dict) -> dict[str, Watchdog]:
    """Extracts the watchdog reports from the expvar document."""
    reports = variables.get("health") or []
    return {
        r["name"]: Watchdog(
            name=r["name"],
            state=r.get("state", ""),
            healthy=bool(r.get("healthy")),
            reason=r.get("reason", ""),
            restarts=int(r.get("restarts", 0)),
        )
        for r in reports
    }


def parse_sessions(variables: dict) -> dict[str, dict]:
    """Extracts the ETW session statistics from the expvar document."""
    return (variables.get("probe") or {}).get("traces") or {}


PID_RE = re.compile(r"^\s*PID\s*:\s*(?P<pid>\d+)", re.MULTILINE)


def parse_pid(output: str) -> int | None:
    """Extracts the process id from the `sc queryex` output. 0 means stopped."""
    m = PID_RE.search(output)
    return int(m.group("pid")) if m else None


class HealthClient:
    """Reads the expvars the sensor publishes."""

    def __init__(self, url: str = STATS_URL, timeout: float = 5.0):
        self.url = url
        self.timeout = timeout

    def variables(self) -> dict:
        with urllib.request.urlopen(self.url, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def watchdogs(self) -> dict[str, Watchdog]:
        """Returns the watchdog reports. Empty while the sensor is unreachable,
        for example while the service manager restarts it."""
        try:
            return parse_health(self.variables())
        except (urllib.error.URLError, OSError, ValueError) as e:
            log.debug("unable to read the health reports: %s", e)
            return {}

    def sessions(self) -> dict[str, dict]:
        try:
            return parse_sessions(self.variables())
        except (urllib.error.URLError, OSError, ValueError) as e:
            log.debug("unable to read the session statistics: %s", e)
            return {}


class Host:
    """The actions an attacker performs on the host, and the service state."""

    def stop_session(self, name: str) -> None:
        proc = subprocess.run(["logman.exe", "stop", name, "-ets"], capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise SystemTestError(f"logman couldn't stop the '{name}' session: {proc.stdout.strip()}")
        log.info("stopped the '%s' ETW session", name)

    def session_running(self, name: str) -> bool:
        proc = subprocess.run(["logman.exe", "query", name, "-ets"], capture_output=True, text=True, check=False)
        return proc.returncode == 0

    def service_pid(self, name: str = SERVICE_NAME) -> int | None:
        proc = subprocess.run(["sc.exe", "queryex", name], capture_output=True, text=True, check=False)
        return parse_pid(proc.stdout)


@dataclass
class Context:
    client: HealthClient
    host: Host
    log: LogReader
    timeout: float = HEALTH_TIMEOUT
    fatal_timeout: float = FATAL_EXIT_TIMEOUT
    interval: float = 1.0

    def wait_until(self, what: str, cond: Callable[[], bool], timeout: float | None = None) -> float:
        """Polls cond until it holds and returns the seconds it took."""
        start = time.monotonic()
        deadline = start + (self.timeout if timeout is None else timeout)
        while not cond():
            if time.monotonic() >= deadline:
                raise SystemTestError(f"timed out waiting for {what}. Health: {self._describe()}")
            time.sleep(self.interval)
        return time.monotonic() - start

    def wait_healthy(self, components=COMPONENTS, timeout: float | None = None) -> float:
        def healthy() -> bool:
            w = self.client.watchdogs()
            return all(c in w and w[c].state == "healthy" for c in components)

        return self.wait_until(f"{', '.join(components)} to be healthy", healthy, timeout)

    def wait_for_log(self, text: str, since: int, timeout: float | None = None) -> None:
        self.wait_until(f"'{text}' in the log", lambda: text in self.log.read_from(since), timeout)

    def _describe(self) -> str:
        w = self.client.watchdogs()
        if not w:
            return "unavailable"
        return "; ".join(f"{x.name}={x.state} ({x.reason})" if x.reason else f"{x.name}={x.state}" for x in w.values())


@dataclass(frozen=True)
class HealthScenario(ABC):
    name: str

    @abstractmethod
    def run(self, ctx: Context) -> str:
        """Runs the scenario and returns a short detail. Raises on failure."""
        ...


@dataclass(frozen=True)
class AllComponentsHealthy(HealthScenario):

    def run(self, ctx: Context) -> str:
        """The pipeline and both ETW sessions are supervised and healthy."""
        took = ctx.wait_healthy()
        missing = [c for c in COMPONENTS if c not in ctx.client.watchdogs()]
        if missing:
            raise SystemTestError(f"components are not supervised: {missing}")
        return f"healthy after {took:.0f}s"


@dataclass(frozen=True)
class SessionStatsExposed(HealthScenario):

    def run(self, ctx: Context) -> str:
        """The ETW session statistics are published and the kernel session delivers events."""
        sessions = ctx.client.sessions()
        for name in ("kernel", "user"):
            stats = sessions.get(name)
            if stats is None:
                raise SystemTestError(f"no statistics for the {name} session")
            for field in ("events", "events.lost", "buffers.lost", "buffers", "buffers.free"):
                if field not in stats:
                    raise SystemTestError(f"the {name} session statistics lack '{field}'")

        before = sessions["kernel"]["events"]
        ctx.wait_until(
            "the kernel session to deliver events",
            lambda: ctx.client.sessions().get("kernel", {}).get("events", 0) > before,
        )
        # the sampler runs every 5s, give it a full period plus slack
        ctx.wait_until(
            "the kernel session buffers to be sampled",
            lambda: ctx.client.sessions().get("kernel", {}).get("buffers", 0) > 0,
            timeout=15,
        )
        return f"kernel events={ctx.client.sessions()['kernel']['events']}"


@dataclass(frozen=True)
class StoppedSessionIsRestarted(HealthScenario):
    """An attacker stops ETW sessions. The supervisor restarts them in place."""

    sessions: tuple[str, ...]

    def run(self, ctx: Context) -> str:
        ctx.wait_healthy()
        pid = ctx.host.service_pid()
        watchdogs = [SESSION_WATCHDOGS[s] for s in self.sessions]
        before = ctx.client.watchdogs()
        restarts = {w: before[w].restarts for w in watchdogs}
        offset = ctx.log.mark()

        for s in self.sessions:
            ctx.host.stop_session(s)
        start = time.monotonic()

        for w in watchdogs:
            ctx.wait_for_log(f"health: {w} transitioned from healthy to suspect", offset)
            ctx.wait_until(
                f"{w} to be restarted",
                lambda w=w: ctx.client.watchdogs().get(w, Watchdog(w, "", False, "", 0)).restarts > restarts[w],
            )
            ctx.wait_for_log(f"health: restarting {w}", offset)
        if "source stopped" not in ctx.log.read_from(offset):
            raise SystemTestError("the supervisor didn't report the stopped source as the cause")
        for s in self.sessions:
            ctx.wait_until(f"the '{s}' session to run again", lambda s=s: ctx.host.session_running(s))
        recovered = time.monotonic() - start

        ctx.wait_healthy()
        if ctx.host.service_pid() != pid:
            raise SystemTestError("the service process was replaced, the session should be restarted in place")
        return f"restarted in {recovered:.0f}s"


@dataclass(frozen=True)
class PersistentTamperingRestartsTheService(HealthScenario):
    """An attacker keeps stopping a session. Once the restart budget is spent the
    sensor exits and the service manager starts a fresh one."""

    session: str

    def run(self, ctx: Context) -> str:
        ctx.wait_healthy()
        pid = ctx.host.service_pid()
        if not pid:
            raise SystemTestError("the service isn't running")
        offset = ctx.log.mark()
        start = time.monotonic()
        stops = 0

        def replaced() -> bool:
            nonlocal stops
            current = ctx.host.service_pid()
            if current and current != pid:
                return True
            if current == pid and ctx.host.session_running(self.session):
                try:
                    ctx.host.stop_session(self.session)
                    stops += 1
                except SystemTestError as e:
                    log.debug("%s", e)  # the sensor may be going down
            return False

        ctx.wait_until("the service manager to start a new sensor", replaced, timeout=ctx.fatal_timeout)
        took = time.monotonic() - start
        ctx.wait_for_log("is unrecoverable, exiting", offset, timeout=30)
        ctx.wait_healthy()
        return f"stopped the session {stops} times, sensor replaced after {took:.0f}s"


SCENARIOS: dict[str, HealthScenario] = {
    s.name: s
    for s in (
        AllComponentsHealthy("healthy"),
        SessionStatsExposed("session-stats"),
        StoppedSessionIsRestarted("restart-user-session", (USER_SESSION,)),
        StoppedSessionIsRestarted("restart-kernel-session", (KERNEL_SESSION,)),
        StoppedSessionIsRestarted("restart-both-sessions", (USER_SESSION, KERNEL_SESSION)),
        # restarts the service, so it goes last
        PersistentTamperingRestartsTheService("fatal-exit", KERNEL_SESSION),
    )
}


@dataclass
class Result:
    scenario: HealthScenario
    passed: bool = False
    seconds: float = 0.0
    detail: str = ""


def run_all(selected: list[HealthScenario], ctx: Context) -> list[Result]:
    """Runs the scenarios in order. A failed scenario doesn't stop the others,
    since each starts by waiting for a healthy sensor."""
    results = []
    for s in selected:
        log.info("[%s] running", s.name)
        r = Result(s)
        start = time.monotonic()
        try:
            r.detail = s.run(ctx)
            r.passed = True
        except Exception as e:  # noqa: BLE001
            r.detail = str(e)
            log.warning("[%s] %s", s.name, r.detail)
        r.seconds = time.monotonic() - start
        results.append(r)
    return results
