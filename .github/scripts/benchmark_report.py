# Copyright 2026 by Nedim Sabic Sabic
# https://www.fibratus.io
# All Rights Reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#  http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Renders the benchmark data file as a Markdown report.

Regressions raise a warning annotation but never fail the job, because
hosted runners are too noisy to gate on.
"""

import json
import sys

THRESHOLD = 2.0
MAX_ANNOTATED = 5


def ratio(prev, curr):
    """Returns how many times worse curr is than prev, or None if unknown."""
    unit = curr["unit"]
    if unit.endswith("/s"):
        worse, better = prev["value"], curr["value"]
    elif unit.endswith("/op"):
        worse, better = curr["value"], prev["value"]
    else:
        return None
    if better == 0:
        return 1.0 if worse == 0 else float("inf")
    return worse / better


def cell(bench):
    return "{:g} {}".format(bench["value"], bench["unit"])


def table(rows):
    lines = ["| Benchmark | Baseline | Current | Ratio |", "|---|---:|---:|---:|"]
    for name, prev, curr, r in rows:
        lines.append(
            "| `{}` | {} | {} | {} |".format(
                name.replace("|", "\\|"),
                cell(prev) if prev else "-",
                cell(curr),
                "-" if r is None else "{:.2f}".format(r),
            )
        )
    return lines


def compare(entries):
    """Pairs the latest run with the latest run of a different commit."""
    curr = entries[-1]
    base = next(
        (e for e in reversed(entries[:-1]) if e["commit"]["id"] != curr["commit"]["id"]),
        None,
    )
    prevs = {b["name"]: b for b in base["benches"]} if base else {}
    rows = []
    for bench in curr["benches"]:
        prev = prevs.get(bench["name"])
        rows.append((bench["name"], prev, bench, ratio(prev, bench) if prev else None))
    return curr, base, rows


def render(curr, base, rows, regressions):
    lines = ["# Benchmark report", "", "Commit: `{}`".format(curr["commit"]["id"])]
    if base:
        lines.append("Baseline: `{}`".format(base["commit"]["id"]))
    else:
        lines.append("Baseline: none. There is nothing to compare against.")
    if base:
        lines += ["", "## Regressions", ""]
        lines.append(
            "Ratio is how many times worse than the baseline a result is. "
            "The alert threshold is {:g}.".format(THRESHOLD)
        )
        lines.append("")
        lines += table(regressions) if regressions else ["None."]
    lines += ["", "## All results", ""] + table(rows)
    return "\n".join(lines) + "\n"


def main(data_path, report_path):
    with open(data_path, encoding="utf-8") as f:
        data = f.read()
    # the data file may be wrapped in a JavaScript assignment
    data = json.loads(data[data.index("{") :])
    curr, base, rows = compare(data["entries"]["Benchmark"])
    regressions = sorted(
        (row for row in rows if row[3] is not None and row[3] > THRESHOLD),
        key=lambda row: row[3],
        reverse=True,
    )
    with open(report_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(render(curr, base, rows, regressions))
    if regressions:
        worst = ["{} ({:.2f}x)".format(r[0], r[3]) for r in regressions[:MAX_ANNOTATED]]
        msg = "{} benchmark results regressed. Worst:\n{}".format(len(regressions), "\n".join(worst))
        msg = msg.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        print("::warning title=Benchmark regression::" + msg)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
