---
name: create-fibratus-rule
description: Scaffold a new Fibratus detection rule on its own branch. Takes a rule name and a MITRE tactic id (e.g. TA0005), optionally a reference link (Elastic Defend rule, Sigma rule, blog, attack retrospective) to inspire the rule. Use when the user wants to create, add, or start a new Fibratus rule.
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

6. **Offer a way to trigger and test the rule.** Once the rule is drafted, propose how to make it fire, so the user can confirm it works:
   - A **command, script, or minimal program** that produces the exact behavior the condition matches (PowerShell, cmd, a small C/Go/C# snippet, a LOLBin invocation, and so on). Prefer the simplest thing that triggers every predicate in the condition, tied to the specific events and fields used.
   - The **environment needed**: Windows version or build, elevated privileges, required services, tools to install, test files or registry keys to create, and whether a VM or sandbox is advisable. Say so if the technique is risky or noisy (credential dumping, injection, anything that could destabilize the host) and recommend an isolated VM.
   - How to **run Fibratus against the rule**: the exact command to load only this rule (check `fibratus run --help` and the config for the rules directory and filter options, rather than guessing flags) and what alert or output to expect.
   - If useful, a **negative test** that should not fire the rule, to check for false positives.
   - If the condition is empty or the behavior can't be reproduced safely, say so instead of inventing a test.
   - Check any script against the condition's fields before offering it. Don't run attack-like commands yourself. Present them and let the user run them.

7. **Report.** Give the branch name (or say none was created outside the repo), the rule file path, what was filled in, what was left for the user (condition, severity, and so on), any translation gaps from the source rule, and the test proposal from step 6. Don't commit or push unless the user asks.

## Notes

- Field names are never guessed. If `list fields` doesn't show a field, it can't go in the condition.

- Fetch reference links before drafting. Sigma and Elastic rules on GitHub should be read from their raw URLs.
- Only quote what the source rule says. Don't claim detection coverage the condition doesn't provide.
