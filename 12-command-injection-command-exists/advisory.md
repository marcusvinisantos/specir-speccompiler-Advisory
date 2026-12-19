# Security Advisory — Potential OS command injection in `task_runner.command_exists` in SpecCompiler

![CWE-78](https://img.shields.io/badge/CWE--78-555555?style=flat-square) ![COMMAND_INJECTION](https://img.shields.io/badge/COMMAND_INJECTION-red?style=flat-square) ![Class Hardening](https://img.shields.io/badge/CLASS-Hardening%20(latent)-blue?style=flat-square&labelColor=555555) ![Status Draft](https://img.shields.io/badge/STATUS-Draft%20%7C%20pending%20vendor%20contact-lightgrey?style=flat-square)

> **Publication date:** [DD/MM/YYYY]
> **Last updated:** [DD/MM/YYYY]
> **Current severity:** Informational — latent, no reachable path at the analyzed commit (no CVSS score applies to the current state)
> **CVSS if reachable (conditional):** 7.8 — **High** — `CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` — the score **only** in the hypothetical where a caller forwards untrusted input; it does not describe the current state
> **CWE:** CWE-78 — Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')
> **Status:** Draft — pending vendor contact; latent hardening, no standalone CVE recommended
> **Affected versions:** v0.7 and earlier
> **Vendor Resolved new version:** [to be confirmed]

---

## 1. Executive summary

On POSIX systems, `task_runner.command_exists` determines whether a program is installed by running `M.spawn_sync("sh", { "-c", "command -v " .. cmd })`. The command name `cmd` is concatenated directly into the shell command string, so any shell metacharacters it contains would be interpreted by `sh`. At the analyzed commit the callers of this helper pass constants — `"plantuml"`, `"mmdc"`, `"python3"`, `"libreoffice"`, and similar — so the value is not attacker-controlled today and the issue is latent/hardening rather than an exploitable command injection. It is reported because the helper is a reusable primitive: a future caller (including project-local model code) that forwards a name derived from an untrusted document or `project.yaml` would obtain OS command execution with the build user's privileges. The impact of that primitive is arbitrary command execution (demonstrated in the lab by running `id`/`whoami`/`uname` through the injected payload). The safe pattern is already used elsewhere in the codebase (`src/infra/process/libreoffice.lua:56` passes the name as a positional argument instead of interpolating it).

## 2. Affected products

- **Product:** SpecCompiler (SpecIR)
- **Analyzed version:** commit `5a3129f04436922bed55624963f3fdf6e1f86afa` (main, 2026-10-21)
- **Affected versions:** **v0.7 and earlier.** The same `task_runner.lua` code is present in v0.7.
- **Vendor repository:** https://github.com/SpecIR/SpecCompiler
- **Component:** `src/infra/process/task_runner.lua` (`command_exists`)
- **Access vector:** local — reachable only if a caller forwards a value derived from untrusted input into `command_exists`
- **Unaffected:** not assessed

## 3. Vulnerability description

`command_exists` builds the POSIX existence check as a single shell string: `"command -v " .. cmd`, passed to `sh -c`. Because `cmd` is interpolated into that string, shell metacharacters (for example `;`, `` ` ``, `$()`, `|`, or newlines) are parsed by the shell rather than treated as part of a program name. If `cmd` were ever derived from untrusted data, the shell would execute the injected commands with the privileges of the build process. In the analyzed commit all callers pass constants, so the concatenation is not reachable with attacker-controlled input and the risk is latent. The maintainers can eliminate the latent risk entirely by using the no-shell-interpolation form already present in `libreoffice.lua`, which passes the command name as a positional parameter to `sh` and lets the shell quote it.

### Required conditions

- **Authentication:** none.
- **Privilege:** none; any injected command runs with the build user's privileges.
- **Access vector:** local — a caller of `command_exists` must pass a value derived from untrusted input.
- **User interaction:** required — the victim runs a build in which such a caller forwards untrusted data.
- **Configuration:** at the analyzed commit the callers pass constants, so the issue is latent; exploitation requires a future caller that forwards untrusted data into `command_exists` on a POSIX system.

## 4. Impact

### Impact on confidentiality

High if reachable. Arbitrary shell commands run with the build user's privileges and can read any file that user can read.

### Impact on integrity

High if reachable. Commands can modify or create any file the build user can write.

### Impact on availability

High if reachable. Commands can disrupt the build environment or delete data.

The lab PoC demonstrates the primitive's impact by executing `id`, `whoami`, and `uname -sr` through the injected payload and capturing their output — i.e. full command execution as the build user. No impact today, because the analyzed callers pass constant command names.

## 5. Classification

### CVSS

- **CVSS 3.1 (conditional, reference only):** 7.8 — `CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H`
  - This is the score **in the hypothetical where a caller forwards untrusted input** into `command_exists`. It is **not** the current severity: at the analyzed commit no such caller exists, so there is no reachable path and the finding is filed as hardening with no CVE (see section 5.1).
  - `AV:L` — the helper is invoked locally during a build.
  - `AC:L` — once a tainted value reaches the sink, the injection is trivial (append `; <cmd>`); there are no conditions beyond the attacker's control. (Reachability is captured by the hardening/latent status, **not** by inflating Attack Complexity — using `AC:H` to represent "needs a future caller" misuses the metric.)
  - `PR:N` — no privileges.
  - `UI:R` — the victim must run a build that reaches such a caller.
  - `S:U` — the impact is within the build user's scope.
  - `C:H/I:H/A:H` — arbitrary command execution if the value is attacker-controlled.
  - Band note: 7.8 is in the **High** band (7.0–8.9), so the CVSS severity of this vector is High — it cannot be labelled "Low". The *current* state is **Informational/latent** (not reachable), which is a reachability status, not a CVSS severity; CVSS has no "low" rating for an unreachable path (only 0.0 = None). The 7.8/High applies solely to the reachable hypothetical. (For comparison, keeping `AC:H` would yield 7.0 — still High — so the original `6.9` was also arithmetically off.)

### 5.1 Why no CVE is requested

A CVE describes an exploitable vulnerability with an attack vector. At the analyzed commit no caller forwards untrusted input to `command_exists`, so there is no attack vector to score and a CNA could reject a request. This is therefore filed as a **hardening fix** (a pull request / maintainer note), not a CVE request. If a future change introduces a caller that forwards untrusted data (for example a project-local model hook that reads a renderer name from a document attribute), re-file it as an exploitable vulnerability with the 7.8 score above.
- **CVSS 4.0:** to be confirmed.

### CWE

- CWE-78 — Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')

### CAPEC

- CAPEC-88 — OS Command Injection

## 6. Exploitation scenario

1. A future caller (core code or a project-local model) obtains a program name from an untrusted source — for example a diagram-renderer name taken from a Markdown attribute or from `project.yaml`.
2. The caller invokes `task_runner.command_exists(name)` with that value.
3. On POSIX, the value is concatenated into `command -v <name>` and passed to `sh -c`.
4. Shell metacharacters in the value are interpreted and the injected command runs with the build user's privileges.
5. The attacker achieves arbitrary command execution in the build environment.

This chain is not present in the analyzed commit; no caller forwards untrusted data, so step 1 is currently unsatisfiable. A real-world trigger would be a project-local model whose `prepare_task` (or any hook) calls `command_exists` with a name read from an untrusted document attribute.

## 7. Technical evidence

### Affected component (file:line)

- `src/infra/process/task_runner.lua:183-197` (`command_exists`) — the POSIX branch `M.spawn_sync("sh", { "-c", "command -v " .. cmd })` interpolates `cmd` into the shell string.
- `src/infra/process/libreoffice.lua:56` — the safe pattern already used in-tree: `command -v "$1"` with the name passed as a positional argument.

### Vulnerable code

`src/infra/process/task_runner.lua:183-197` at commit `5a3129f0`:

```lua
function M.command_exists(cmd)
    if command_exists_cache[cmd] ~= nil then
        return command_exists_cache[cmd]
    end

    local success
    if is_windows then
        success = M.spawn_sync("where", { cmd }, { timeout = COMMAND_CHECK_TIMEOUT_MS })
    else
        success = M.spawn_sync("sh", { "-c", "command -v " .. cmd }, { timeout = COMMAND_CHECK_TIMEOUT_MS })
    end

    command_exists_cache[cmd] = success
    return success
end
```

The safe pattern used by `src/infra/process/libreoffice.lua:56`:

```lua
        ok, out = task_runner.spawn_sync("sh", { "-c", 'command -v "$1"', "sh", name })
```

Payload that demonstrates the impact when the value is controllable (writes command output as the build user):

```lua
-- runs: sh -c "command -v sysroot_bin_not_real; { id; whoami; uname -sr; } > /tmp/.../pwned-cmd-12.txt"
task_runner.command_exists("sysroot_bin_not_real; { id; whoami; uname -sr; } > <marker>")
```

### Observed result

Running the packaged `exploit-poc-12.sh` against the analyzed commit produced the marker file containing the output of the injected commands, proving arbitrary command execution:

```text
payload injetado: command -v sysroot_bin_not_real; { id; whoami; uname -sr; } > .../pwned-cmd-12.txt
command_exists -> true
>>> INJEÇÃO CONFIRMADA (execução arbitrária). Conteúdo de .../pwned-cmd-12.txt:
    uid=0(root) gid=0(root) grupos=0(root),141(docker),990(ollama)
    root
    Linux 6.x+kali-amd64
```

The corrected form (`sh -c 'command -v "$1"' sh <cmd>`) did **not** execute the injected commands (marker absent), confirming the fix.

### Screenshots

The screenshots below are produced by the manual walkthrough in section 8 (see the step mapping there).

<table>
  <tr>
    <td><img src="images/poc-12-command-check.png" alt="command_exists shell concatenation and the constant call sites" width="480"></td>
    <td><img src="images/poc-12-command-inject.png" alt="injected command executing and writing id/whoami/uname" width="480"></td>
  </tr>
  <tr>
    <td align="center">The POSIX branch concatenates <code>cmd</code> into the shell string (step 1)</td>
    <td align="center"><code>exploit-poc-12.sh</code>: injected command runs as the build user (step 2)</td>
  </tr>
</table>

## 8. Proof of concept — manual walkthrough

This section is written to be executed **by hand**, one step at a time, so each step can be captured in a screenshot. Run everything in an isolated test machine or container.

> Before you start: this is a Linux/macOS `bash` walkthrough. The PoC needs **`lua5.4`** plus the compiled `luv.so` in `$VENDOR` (the helper uses `uv.spawn`).

**Screenshot map**

| Screenshot file | Produced by |
|---|---|
| `images/poc-12-command-check.png` | Step 1 (the vulnerable POSIX branch and the constant call sites) |
| `images/poc-12-command-inject.png` | Step 2 (the injected command executing and the marker) |

A packaged runner, **`exploit-poc-12.sh`**, performs all of the steps below.

### Step 0 — Tools and environment

```bash
lua5.4 -v

export SPECCOMPILER_HOME="$HOME/SpecCompiler"
export VENDOR="$HOME/specc-vendor"
export SPECCOMPILER_DIST="$VENDOR"
export LUA_PATH="$SPECCOMPILER_HOME/src/?.lua;$SPECCOMPILER_HOME/src/?/init.lua;$SPECCOMPILER_HOME/?.lua;$SPECCOMPILER_HOME/?/init.lua;$VENDOR/?.lua;$VENDOR/?/init.lua;$VENDOR/slaxml/?.lua;;"
export LUA_CPATH="$VENDOR/?.so;$VENDOR/?/?.so;;"
git -C "$SPECCOMPILER_HOME" rev-parse HEAD
```

**Expected result:** the Lua 5.4 version and the commit:
```text
5a3129f04436922bed55624963f3fdf6e1f86afa
```

### Step 1 — The vulnerable shell concatenation

```bash
sed -n '183,197p' "$SPECCOMPILER_HOME/src/infra/process/task_runner.lua"
grep -rn "task_runner.command_exists(" "$SPECCOMPILER_HOME/models" "$SPECCOMPILER_HOME/src"
```

**Expected result:**
```lua
        success = M.spawn_sync("sh", { "-c", "command -v " .. cmd }, { timeout = COMMAND_CHECK_TIMEOUT_MS })
```
and the call sites showing constants (`command_exists("plantuml")`, `command_exists("mmdc")`).

> **Screenshot 1 (`images/poc-12-command-check.png`):** the `command -v " .. cmd` branch and the constant call sites.

### Step 2 — Demonstrate the impact (arbitrary command execution)

```bash
bash "$SPECCOMPILER_HOME/../advisory-repo/12-command-injection-command-exists/exploit-poc-12.sh"
# or simply: bash exploit-poc-12.sh   (from the advisory folder)
```

The runner calls `command_exists` with a payload that appends commands after the program name:

```lua
tr.command_exists("sysroot_bin_not_real; { id; whoami; uname -sr; } > <marker>")
```

**Expected result:** the injected group runs and the marker file holds the command output:
```text
>>> INJEÇÃO CONFIRMADA (execução arbitrária). Conteúdo de .../pwned-cmd-12.txt:
    uid=0(root) gid=0(root) ...
    root
    Linux 6.x+kali-amd64
```

> **Screenshot 2 (`images/poc-12-command-inject.png`):** the injected `command -v …; { id; whoami; uname -sr; }` and the resulting marker.

### Step 3 — Why it is latent today

```bash
grep -rn "task_runner.command_exists(" "$SPECCOMPILER_HOME/models" "$SPECCOMPILER_HOME/src"
```

**Expected result:** every call site passes a constant (`"plantuml"`, `"mmdc"`, …) — hence latent.

### Step 4 — Verify the fix

The runner also shows the corrected form (name as a positional argument) not executing the injection:
```text
spawn_sync (corrigido) ok = false
>>> [PASS] não executou (correção eficaz)
(referência: src/infra/process/libreoffice.lua usa 'command -v "$1"' — a forma segura)
```

### Step 5 — Cleanup

```bash
rm -rf "$HOME/cmdinj-poc-12"
```

**Expected result:** no output.

### Notes and limitations

- The primitive is confirmed, but at the analyzed commit every caller passes a constant, so the issue is **latent** and no end-to-end attack path exists. No standalone CVE is recommended.
- The PoC shows the impact of the primitive (full command execution), which is what a future reachable caller would inherit.

## 9. Reproduction steps (summary)

1. Identify a caller of `task_runner.command_exists` that forwards a value derived from untrusted input (none exists at the analyzed commit).
2. Pass a name containing a shell metacharacter from that caller.
3. Observe that the shell interprets the metacharacter and runs the injected command.

Because step 1 is not satisfiable at this commit, the finding is reported as hardening rather than an exploitable vulnerability.

## 10. Mitigation

- Never concatenate the command name into a shell string.
- Use the no-interpolation form `sh -c 'command -v "$1"' sh <cmd>`, as already done in `libreoffice.lua`.
- Alternatively, resolve the program by scanning `$PATH` in Lua and avoid invoking a shell at all.
- If the value can ever come from data, validate it against a strict allow-list of known program names before passing it to the helper.

## 11. Fix

Recommended change: pass the command name as a positional argument so the shell quotes it.

```lua
    local success
    if is_windows then
        success = M.spawn_sync("where", { cmd }, { timeout = COMMAND_CHECK_TIMEOUT_MS })
    else
        success = M.spawn_sync("sh", { "-c", 'command -v "$1"', "sh", cmd }, { timeout = COMMAND_CHECK_TIMEOUT_MS })
    end
```

### Implemented change

[to be completed]

## 12. Detection and indicators

- Callers that pass a non-constant string into `task_runner.command_exists`.
- Source occurrences of `"command -v " .. cmd` (shell interpolation) in `src/` and `models/`.
- Shell metacharacters (`;`, `` ` ``, `$`, `|`, newline) in values reaching the helper.

### Example log search

```bash
# Find shell interpolation of command names (Lua concatenation into "command -v ")
grep -rnF '"command -v " ..' src models 2>/dev/null
# Find call sites of the helper to review their arguments
grep -rnF 'command_exists(' src models 2>/dev/null
```

## 13. Disclosure timeline

| Date | Event |
|------|-------|
| [DD/MM/YYYY] | Vulnerability identified and reproduced in an isolated lab |
| [DD/MM/YYYY] | First notification sent to the maintainer |
| [DD/MM/YYYY] | Acknowledgement received |
| [DD/MM/YYYY] | Vulnerability validated |
| [DD/MM/YYYY] | CVE requested |
| [DD/MM/YYYY] | Fix available |
| [DD/MM/YYYY] | Advisory published |
| [DD/MM/YYYY] | Last update |

## 14. Vendor communication

- **Vendor:** SpecCompiler (SpecIR)
- **Channel used:** [to be completed]
- **Date of first notification:** [DD/MM/YYYY]
- **Response status:** [to be completed]
- **Vendor position:** [to be completed]

## 15. Credits

The vulnerability was identified and reported by:

| Role | Name |
|------|------|
| Researcher (discovery and report) | Marcus Santos (M4r7vini) |

## 16. References

- CWE-78 — Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection'): https://cwe.mitre.org/data/definitions/78.html
- CAPEC-88 — OS Command Injection: https://capec.mitre.org/data/definitions/88.html
- Vendor repository: https://github.com/SpecIR/SpecCompiler

## 17. Revision history

| Version | Date | Description |
|---------|------|-------------|
| 1.0 | [DD/MM/YYYY] | Initial publication |

## 18. Legal notice

This advisory is published for educational, defensive, and security-improvement purposes.

The information presented was obtained in an authorized environment and disclosed responsibly or in a coordinated manner. The author does not encourage the use of this information for unauthorized access, service disruption, privacy violations, or any illegal activity.

Use of the information in this document is the sole responsibility of the reader.

## 19. Contact

- Email: marcus.vini.gyn@gmail.com
