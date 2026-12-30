---
name: create-fibratus-rule
description: Scaffold a new Fibratus detection rule on its own branch. Takes a rule name and a MITRE tactic id (e.g. TA0005), optionally a reference link (Elastic Defend rule, Sigma rule, blog, attack retrospective) to inspire the rule. Builds a harmless test binary that proves the rule fires and withstands adversary evasions. Use when the user wants to create, add, or start a new Fibratus rule, or to validate one with a test binary.
argument-hint: <rule name> <MITRE tactic id> [reference link or extra context]
---

# Create a Fibratus rule

Inputs:

- **Rule name** (required), e.g. `Socket creation from unbacked memory`.
- **MITRE tactic id** (required), e.g. `TA0005`. Valid ids are the keys of the `tactics` map in `cmd/fibratus/app/rules/create.go` in the Fibratus repo. If missing or invalid, ask the user instead of guessing.
- **Extra context** (optional): a link to an Elastic Defend rule, a Sigma rule, a blog post, or free text describing the behavior. The rule should be inspired by or mirror it.

## Steps

0. **Detect the context.** Run `git rev-parse --show-toplevel` from the current directory and check that `go.mod` there declares the module `github.com/rabbitstack/fibratus`.
   - **In the Fibratus repo:** use that directory as `<root>` for every step below.
   - **Anywhere else:** do not create a git branch (skip step 1) and do not ask for a checkout path. Write the rule into the current directory and use the binary from step 2. Skip the repo-only checks: the `create.go` tactic lookup, the neighbouring rules in `<root>/rules`, `AGENTS.md`, and the `macros` directory. For macros, rely on `fibratus.exe list` output and the rules in the current directory.

1. **Branch off master (Fibratus repo only).**
   - Run `git status --short`. If tracked files are modified, tell the user and ask before switching. Untracked files don't matter.
   - Derive the branch name: lowercase the rule name, replace every run of non-alphanumeric characters with a single hyphen, trim hyphens, append `-rule`. `Socket creation from unbacked memory` gives `socket-creation-from-unbacked-memory-rule`.
   - Run `git switch -c <branch> master`. Do not pull, push, or change anything else. If the branch already exists, tell the user and stop.

2. **Locate the binary.** In the Fibratus repo, prefer `<root>/cmd/fibratus/fibratus.exe`. Otherwise use `fibratus` from the `PATH`, then `C:\Program Files\Fibratus\Bin\fibratus.exe`. If none exists, tell the user. In the repo, ask whether to build it (`make build` or `go build ./cmd/fibratus`) and don't build unprompted. Below, `fibratus.exe` means the binary found here.

3. **Scaffold the file.** `rules create` writes into the **current directory**. In the repo run it from `<root>/rules`, elsewhere from the current directory:

   ```
   cd <root>/rules && <fibratus.exe> rules create "<rule name>" -t <TACTIC_ID>
   ```

   The result is `rules/<tactic_name>_<rule_name>.yml`, with name, a fresh UUID, version `1.0.0`, tactic labels, and `min-engine-version` filled in. Keep the generated `id`, `version`, and `min-engine-version` as they are. If the binary's `min-engine-version` looks off compared with neighboring rules, mention it.

4. **Fill in the template.**
   - `description`: replace the placeholder with a meaningful block starting with "Identifies ..." or "Detects ...". Derive it from the rule name and the extra context. No filler.
   - Add technique and sub-technique labels when the context makes them clear (`technique.id`, `technique.name`, `technique.ref`, `subtechnique.*`), following the format of existing rules in `<root>/rules`.
   - Add `references:` with the links the user provided and any relevant external write-ups you found (Elastic/Sigma rules, blogs, research). Never add MITRE ATT&CK links: they are already in the labels. Never add a link you haven't fetched.
   - Add `severity:` only if you're confident. Otherwise set the default as `high`.
   - `condition`: if the user gave a Sigma/Elastic rule or enough detail, draft the condition.
     - **Never guess or invent field names.** Every field in the condition must come from the output of `fibratus.exe list fields` (run it, and filter the output with grep for the area you need, e.g. `evt.`, `ps.`, `file.`, `thread.`). Use the exact name, type, and event availability it reports. Use `list events` to confirm event names. Existing rules in `<root>/rules` are good usage examples, but `list fields` is the source of truth.
     - **Formatting:** put the first predicate on the line after `condition: >`, indented two spaces. Put `and`/`or` at the end of each line, never on a line of its own. Indent continuation lines to line up under the first predicate, and put a long `in`/`imatches` list on its own indented lines. Copy the layout of existing rules (for example `defense_evasion_potential_injection_via_dotnet_debugging.yml`). Good:
       ```
       condition: >
         spawn_process and
         ps.parent.exe != '' and
         ps.exe not imatches
           (
             '?:\\Program Files\\IIS Express\\iisexpress.exe'
           ) and
         ps.parent.exe not imatches '?:\\Program Files (x86)\\Microsoft Visual Studio\\*.exe'
       ```
       Express negation on the field with the `not` variants of the operator, never as a leading `not`: `ps.exe not imatches (...)`, `ps.name not iin (...)`, `ps.parent.exe not imatches '...'`. Use one such predicate per excluded field. Only use a leading `not` to negate a grouped expression, and then it must be followed by `(`.
     - Follow the rule design best practices in the repo's `AGENTS.md` (if it's not on the current branch, check `master` with `git show master:AGENTS.md`, and carry on without it if absent).
     - If the source can't be translated cleanly because Fibratus lacks the telemetry or field, say so explicitly. If there's no source and the behavior isn't clear, leave the condition empty and say it needs the user's input.

5. **Validate.** Run `fibratus.exe rules validate` against the new file when a condition was drafted. Check `rules validate --help` for how to point it at a file or directory. Report errors as-is and fix them if the fix is obvious.

6. **Prove the rule with a test binary.** A rule that validates only parses. Build a small harmless program that performs the behavior, run it against the sensor, and show that the rule fires, survives evasions and stays quiet on legitimate use. If the condition is empty or the behavior can't be reproduced safely, say so and skip this step instead of inventing a test.

   **6.1 List the evasions first.** Go through the condition predicate by predicate and ask what an attacker would change to make it false while the technique still works. Write the answers down before writing code, otherwise the cases end up testing what the rule already catches. Take the ones that apply:

   | The rule relies on | Evasion to try |
   |---|---|
   | Process name or path | Copy or rename the binary, run it from another directory, run it from a directory the rule excludes that an ordinary user can write to |
   | Command line | Reordered or abbreviated flags, extra quotes, `/` instead of `-`, or the API call with no command line at all |
   | Parent process | Another parent, an intermediate process, parent spoofing between the test's own processes |
   | An API in the callstack | The `Nt*` counterpart, another API with the same effect, a direct or an indirect syscall (see `pkg/probe/_fixtures/direct-syscall` and `indirect-syscall`) |
   | Access mask, protection or region type | The smallest mask that still works, `RW` then `RX` instead of `RWX`, mapped or image memory instead of private |
   | File, registry or pipe path | Other letter case, 8.3 names, `\\?\` prefix, junctions, hard links, write to another name and rename |
   | Sequence | Pause longer than `maxspan`, steps split over threads or processes, unrelated events in between |
   | Signature or trusted directory exclusions | The behavior driven from a signed interpreter or host process |

   Aim for the two to five evasions that a real attacker would try first. Drop those that no longer perform the technique, and say which ones you left out and why.

   **6.2 Write the binary.** Work in `%TEMP%\fibratus-rule-tests\<rule file name without .yml>`, not in the repo, so nothing is committed or loaded by accident.
   - Check which toolchains exist (`go version`, `gcc --version`, `where.exe cl`, `dotnet --list-sdks`, `python --version`) and don't install any. Go is the default. Use C or C++ when the callstack, syscalls or memory layout matter, because the Go runtime adds its own frames and memory events. Use Python or PowerShell only if a signed or interpreted host is the point of the case.
   - One program with the case name as its argument is enough, unless a case needs another image name or language.
   - Every case **verifies its own effect** and exits with 0 only if the behavior happened, for example the key was written or the thread ran. On any error it prints the failing call and its error code and exits with another code. A case that failed quietly looks just like a missed detection.
   - Add at least one **benign** case: the closest legitimate behavior, which must not fire.
   - Don't shape the binary after the rule. It performs the technique the way an attacker would. If a predicate only holds because of an artificial detail of the binary, the rule is wrong.

   **6.3 Keep it harmless.** All of these apply to every case:
   - It only touches what it created: its own child processes, a fresh temp directory, a key such as `HKCU\Software\FibratusRuleTest`, loopback connections. If the technique needs a fixed system location, use a unique name there, restore what was changed, and tell the user first.
   - Injected or executed code does nothing. A function that returns, or a shellcode of a single `ret`, is enough.
   - It doesn't read or keep real credentials, dump the memory of processes it doesn't own, turn off or modify security products, leave persistence behind, destroy data, download anything or contact other hosts.
   - It cleans up on every exit path and has a time limit.
   - It isn't packed or obfuscated, and the evasions are aimed at the predicates of this rule only, never at getting past antivirus or another product. If antivirus blocks it, report that. Don't add exclusions.
   - If only a sensitive target such as LSASS can satisfy the condition, don't build that case. Test the parts that a decoy process can cover, state what is left unproven, and recommend an isolated VM.

   **6.4 Let the user run it.** Building needs no permission. Don't run the cases or start a sensor yourself. Tell the user what each case does, where it should run and whether you advise a VM, then give the commands to run by hand, with the real paths, rule name and case names filled in.

   If no sensor is running, start one with only this rule, from an elevated prompt:

   ```
   <fibratus.exe> sensor --rules.rule-paths="<rule file>" --rules.macro-paths="<root>\rules\macros\*.yml" --logging.log-stdout
   ```

   Watch for the alert. The log is `<binary dir>\..\Logs\fibratus.log` unless `logging.path` says otherwise:

   ```
   Get-Content "<sensor log>" -Tail 0 -Wait | Select-String -SimpleMatch "rule fired=[<rule name>]"
   ```

   Then run the cases in another prompt. Give them in exactly this form, a single block with the `cd` first, one line per case, `; $LASTEXITCODE` after each command and the aligned comment saying what you expect:

   ```powershell
   cd "$env:TEMP\fibratus-rule-tests\<rule file name without .yml>"
   .\bin\case.exe baseline; $LASTEXITCODE        # should fire
   .\bin\case.exe image-resource; $LASTEXITCODE  # unsure
   .\bin\case.exe nt-map; $LASTEXITCODE          # should fire
   .\bin\case.exe renamed-copy; $LASTEXITCODE    # expected to get through
   python -I host.py; $LASTEXITCODE              # expected to get through
   .\bin\case.exe version-query; $LASTEXITCODE   # should stay quiet
   ```

   - The comment is one of `should fire`, `unsure`, `expected to get through` or `should stay quiet`. Repeat this block in the report.
   - Tell the user to run the lines one at a time, waiting a few seconds for the alert. The exit code must be 0, otherwise the case proves nothing.
   - A sensor that is already running works too. The rule has to be among its `rules.rule-paths`, with `rules.log` enabled. It reloads changed rule files, so check the log for load errors after an edit. Only one sensor can run at a time, so never stop theirs yourself.
   - Other loaded rules see the cases too. Warn the user if one of them, or the rule under test, has a `kill` or `isolate` action that the cases could set off.
   - If the condition depends on the integrity level or the parent process, say which kind of prompt to use.
   - For a Linux rule, give the matching shell commands.

   **6.5 Judge the result.**
   - A nonzero exit code: the case didn't perform the behavior. Fix the binary, it says nothing about the rule.
   - An alert for a process outside the tree of the binary: read it in the sensor log. It is either a false positive or an event that Fibratus attributes to another process.
   - A **baseline** that doesn't fire: find the predicate that fails. Start `fibratus.exe run` with a part of the condition as the filter and add predicates until the event disappears. If the event never shows up, the telemetry is missing, which is a gap to report.
   - An **evasion** that doesn't fire is a weakness of the rule. Anchor the condition on what the technique can't avoid and run **all** cases again. Never fix it by matching the name, path or strings of the test binary, and never drop the case or change its kind to get a pass.
   - A **benign** case that fires is a false positive. Narrow the condition, then run all cases again.
   - Stop after three rounds, or earlier if a fix would cost too many false positives or needs telemetry Fibratus lacks. Keep the case as failed and report it as a known gap.
   - After any change to the condition, repeat step 5.

7. **Report.** Give the branch name (or say none was created outside the repo), the rule file path, what was filled in, what was left for the user (condition, severity, and so on), any translation gaps from the source rule, and the test results: a table with every case, what it does, and whether the rule fired. List the evasions that still get through and those not tested. If the binary wasn't run, say plainly that the rule is **unproven** and give the command to run it. Never call a rule proven or evasion resistant beyond the cases that ran. Give the path of the test sources, and offer to delete them or keep them. Don't commit or push unless the user asks.

## Notes

- Field names are never guessed. If `list fields` doesn't show a field, it can't go in the condition.

- Fetch reference links before drafting. Sigma and Elastic rules on GitHub should be read from their raw URLs.
- Only quote what the source rule says. Don't claim detection coverage the condition doesn't provide.
