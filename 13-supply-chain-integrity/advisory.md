# Security Advisory — Supply-chain integrity failures in SpecCompiler (plaintext HTTP download and unverified dependencies)

![CWE-494](https://img.shields.io/badge/CWE--494-555555?style=flat-square) ![SUPPLY_CHAIN](https://img.shields.io/badge/SUPPLY_CHAIN-orange?style=flat-square) ![Severity Medium](https://img.shields.io/badge/SEVERITY-Medium-orange?style=flat-square&labelColor=555555) ![CWE-319](https://img.shields.io/badge/CWE--319-555555?style=flat-square) ![Status Draft](https://img.shields.io/badge/STATUS-Draft%20%7C%20pending%20vendor%20contact-lightgrey?style=flat-square)

> **Publication date:** [DD/MM/YYYY]
> **Last updated:** [DD/MM/YYYY]
> **Severity:** Medium (scored on supply-chain integrity; code execution is the worst-case escalation)
> **CVSS:** 6.4 — `CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:H/A:L` — scored on integrity (supply-chain tampering via the cleartext dkjson fetch); full code execution is the worst case and would reach 7.5
> **CWE:** CWE-494 — Download of Code Without Integrity Check; CWE-319 — Cleartext Transmission of Sensitive Information
> **Status:** Draft — pending vendor contact; single consolidated advisory (dkjson item is CVE-eligible; rest hardening)
> **Affected versions:** v0.7 and earlier
> **Vendor Resolved new version:** [to be confirmed]

---

## 1. Executive summary

The build and installation pipeline of SpecCompiler downloads code and tools that it later loads or executes without verifying their integrity. In particular, `scripts/build-extensions.sh:94` fetches `dkjson.lua` over plain HTTP (`http://dkolf.de/...`), and that file is loaded as Lua at runtime; an on-path network attacker or a compromised mirror can substitute arbitrary Lua that then executes in the compiler's process. The remaining dependencies — `luv`, `lua-zip`, `lsqlite3`, `slaxml`, `amath`, `sqlite-wasm`, `plantuml.jar`, `deno`, and `node` — are pinned by version, tag, or commit but are downloaded without checksum or signature verification, and several are pulled via movable git tags. `scripts/install.sh` also documents and uses `curl … | bash` served from the mutable `raw.githubusercontent.com/.../main` ref. Finally, the container `Dockerfile` declares no `USER`, so the image runs as root (trivy `AVD-DS-0002`, HIGH), and no `HEALTHCHECK` (trivy `AVD-DS-0026`, LOW). Together these weaknesses undermine the integrity of the build and distribution chain and increase the blast radius of any other issue.

## 2. Affected products

- **Product:** SpecCompiler (SpecIR)
- **Analyzed version:** commit `5a3129f04436922bed55624963f3fdf6e1f86afa` (main, 2026-10-21)
- **Affected versions:** **v0.7 and earlier.** The same `scripts/*.sh` and `Dockerfile` are present in v0.7.
- **Vendor repository:** https://github.com/SpecIR/SpecCompiler
- **Component:** `scripts/build-extensions.sh`, `scripts/install.sh`, `Dockerfile` (build/install/distribution pipeline)
- **Access vector:** network — an on-path attacker can intercept the plaintext HTTP download, and mutable refs (`main`, movable tags) can be repointed
- **Unaffected:** not assessed

## 3. Vulnerability description

The build scripts fetch third-party code and binaries at build time. One dependency, `dkjson`, is downloaded over unencrypted HTTP and is then loaded as Lua at runtime (`require("dkjson")`), so an attacker able to modify the response can execute chosen code inside the compiler. The other downloads are performed over HTTPS but without any checksum or signature verification. Note the dependencies are not uniform: `AMATH_COMMIT` and `SHA2_COMMIT` are pinned to immutable commit SHAs (content-stable — the only gap there is the missing file checksum, a defense-in-depth item), whereas `LUV_TAG`, `LUAZIP_TAG`, `SLAXML_TAG` (and `LSQLITE3_VERSION`) use **movable** git tags, and `install.sh` uses the `main` branch — these can be repointed to different content. So the universal weakness is the absent checksum; the movable-ref weakness applies specifically to the tag/branch cases, not the commit-pinned ones. The installation path relies on piping a script from `raw.githubusercontent.com/.../main` directly into a shell. The runtime container image runs as root because the `Dockerfile` has no `USER` directive, and it declares no `HEALTHCHECK`. These conditions allow a compromised or substituted dependency, installer, or image layer to execute in the build or runtime environment.

### Required conditions

- **Authentication:** none for a network attacker positioned to intercept the plaintext HTTP download or otherwise intercept a fetch.
- **Privilege:** none on the build host; downloaded code runs with the build/runtime user's privileges (root, per the image).
- **Access vector:** network — interception or substitution of the plaintext HTTP download, or repointing of a mutable ref.
- **User interaction:** required — an operator runs the build/install scripts or builds the container image.
- **Configuration:** the default build/install/distribution flow.

## 4. Impact

### Impact on confidentiality

Medium. A substituted dependency executes in the build environment and can read whatever the build process can read.

### Impact on integrity

High. Substituted code executes in the compiler process and can alter build inputs, outputs, and artifacts.

### Impact on availability

Low to Medium. A compromised dependency can disrupt or abort the build; the root container widens the impact of any write or execution.

## 5. Classification

### CVSS

- **CVSS 3.1:** 6.4 — `CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:H/A:L`
  - The advisory is kept as a single consolidated report, scored on its concrete vector: `dkjson` fetched over cleartext HTTP and then `require`d. The other items (HTTPS downloads without checksum, movable git tags, `curl | bash` from `main`, root container) widen the blast radius but are hardening, not separately scored.
  - `AV:N` — the attack is a network man-in-the-middle on the plaintext HTTP fetch.
  - `AC:H` — the attacker must hold an on-path position (or compromise the mirror) at build time.
  - `PR:N` — no privileges.
  - `UI:R` — an operator must run the build/install that performs the fetch.
  - `S:U` — the impact stays within the build/runtime user's scope.
  - `C:L/I:H/A:L` — the **guaranteed** impact of the missing integrity control is tampering of the fetched code/artifact (`I:H`); confidentiality and availability are secondary consequences of the resulting substitution (`L`). Scoring integrity-primary matches the weakness class (CWE-494 / CWE-319).
  - Worst-case note: if the substituted Lua is treated as full code execution (`C:H/I:H/A:H`), the same vector reaches **7.5**, and an unattended CI build (`UI:N`, full impact) reaches **8.1**. The 6.4 figure is the deliberately conservative, integrity-focused reading for this consolidated advisory.
- **CVSS 4.0:** to be confirmed.

### CWE

- CWE-494 — Download of Code Without Integrity Check
- CWE-1104 — Use of Unmaintained Third Party Components (supporting)

### CAPEC

- CAPEC-184 — Software Integrity Attack
- CAPEC-538 — Open-Source Library Manipulation

## 6. Exploitation scenario

1. The attacker positions themselves on the network path between the build host and `dkolf.de` (or compromises the mirror that serves `dkjson.lua`).
2. The operator runs the build script, which fetches `dkjson.lua` over plain HTTP and places it in the vendor directory without any hash check.
3. The compiler loads the substituted `dkjson.lua` as Lua during the build.
4. The attacker's Lua code executes with the build user's privileges.
5. For the other dependencies, the attacker substitutes a download served from a repointed mutable tag, or supplies a modified installer script through the `raw.githubusercontent.com/.../main` URL.

## 7. Technical evidence

### Affected component (file:line)

- `scripts/build-extensions.sh:94` — `dkjson` downloaded over plain HTTP, later loaded as Lua.
- `src/infra/logger.lua:3`, `models/default/types/floats/listing.lua:52` — `require("dkjson")`, i.e. the fetched file runs as code.
- `scripts/build-extensions.sh` — further downloads (`luv`, `lua-zip`, `lsqlite3`, `slaxml`, `amath`, `sqlite-wasm`) without checksum/verification; some via movable git tags.
- `scripts/install.sh:6`, `:15`, `:62` — `curl … | bash` and `raw.githubusercontent.com/.../main`.
- `Dockerfile` — no `USER` (runs as root), no `HEALTHCHECK`.
- Build stage in `Dockerfile` also fetches `plantuml.jar`, `deno`, and `node` without checksum verification.

### Vulnerable code

`scripts/build-extensions.sh:94` at commit `5a3129f0`:

```bash
[ -f "$OUT/dkjson.lua" ] || curl -sL "http://dkolf.de/dkjson-lua/dkjson-${DKJSON_VERSION}.lua" -o "$OUT/dkjson.lua"
```

The fetched file is executed as Lua:

```lua
-- src/infra/logger.lua:3
local json = require("dkjson")
-- models/default/types/floats/listing.lua:52
local dkjson = require("dkjson")
```

`scripts/install.sh:6`, `:15`, `:62`:

```bash
#   curl -fsSL https://raw.githubusercontent.com/specir/SpecCompiler/main/scripts/install.sh | bash
...
GITHUB_RAW="https://raw.githubusercontent.com/specir/SpecCompiler/main"
...
    curl -fsSL "$GITHUB_RAW/scripts/specc" -o "$BIN_DIR/specc"
```

`scripts/build-extensions.sh` (other downloads, excerpt):

```bash
  ( cd "$TMP" && git clone -q --depth 1 --branch "$LUV_TAG" --recurse-submodules https://github.com/luvit/luv.git \
  ( cd "$TMP" && git clone -q --depth 1 --branch "$LUAZIP_TAG" https://github.com/brimworks/lua-zip.git \
```

`Dockerfile` runtime stage (no `USER`; no `HEALTHCHECK`):

```dockerfile
WORKDIR /workspace
ENTRYPOINT ["specc"]
```

The file contains no `USER` directive and no `HEALTHCHECK` instruction.

### Observed result

The plaintext fetch returns the Lua file over unencrypted HTTP (no transport security, no hash check):

```text
94:[ -f "$OUT/dkjson.lua" ] || curl -sL "http://dkolf.de/dkjson-lua/dkjson-${DKJSON_VERSION}.lua" -o "$OUT/dkjson.lua"
--- canal é texto claro? ---
HTTP/1.1 200 OK
```

`trivy config` reports the container misconfigurations:

```text
Tests: 16 (SUCCESSES: 14, FAILURES: 2)
AVD-DS-0002 (HIGH): Specify at least 1 USER command in Dockerfile with non-root user as argument
AVD-DS-0026 (LOW): Add HEALTHCHECK instruction in your Dockerfile
```

A packaged runner (`poc.sh`) reproduces all of the above.

### Screenshots

The screenshots below are produced by the manual walkthrough in section 8 (see the step mapping there).

<table>
  <tr>
    <td><img src="images/poc-13-http-download.png" alt="dkjson downloaded over plaintext HTTP" width="320"></td>
    <td><img src="images/poc-13-dockerfile-root.png" alt="Dockerfile with no USER and no HEALTHCHECK" width="320"></td>
    <td><img src="images/poc-13-supplychain-run.png" alt="poc.sh run: full supply-chain evidence" width="320"></td>
  </tr>
  <tr>
    <td align="center">Dependency fetched over <code>http://</code> without a checksum (step 1)</td>
    <td align="center">Image runs as root; no <code>HEALTHCHECK</code> (step 4)</td>
    <td align="center"><code>poc.sh</code> run — full evidence (steps 1–5)</td>
  </tr>
</table>

## 8. Proof of concept — manual walkthrough

This section is written to be executed **by hand**, one step at a time, so each step can be captured in a screenshot. The PoC inspects the build/install/distribution artifacts; it does not run an exploit.

> Before you start: this is a Linux/macOS `bash` walkthrough. `trivy` is optional (the grep-based evidence works without it).

**Screenshot map**

| Screenshot file | Produced by |
|---|---|
| `images/poc-13-http-download.png` | Step 1 (plaintext HTTP download + no checksum) |
| `images/poc-13-dockerfile-root.png` | Step 4 (Dockerfile with no `USER`/`HEALTHCHECK`) |
| `images/poc-13-supplychain-run.png` | The packaged `poc.sh` run (all evidence) |

A packaged runner (`poc.sh`) performs all of the steps below.

### Step 0 — Environment

```bash
export SPECCOMPILER_HOME="$HOME/SpecCompiler"
cd "$SPECCOMPILER_HOME"
git rev-parse HEAD
```

**Expected result:**
```text
5a3129f04436922bed55624963f3fdf6e1f86afa
```

### Step 1 — Plaintext HTTP download

```bash
grep -n "http://" scripts/build-extensions.sh
curl -sSI "http://dkolf.de/dkjson-lua/dkjson-2.8.lua" | head -1
```

**Expected result:**
```text
94:[ -f "$OUT/dkjson.lua" ] || curl -sL "http://dkolf.de/dkjson-lua/dkjson-${DKJSON_VERSION}.lua" -o "$OUT/dkjson.lua"
HTTP/1.1 200 OK
```

> **Screenshot 1 (`images/poc-13-http-download.png`):** the `http://…dkjson…` line and the `HTTP/1.1 200 OK` (no TLS).

### Step 2 — No integrity verification

```bash
grep -nE "sha256|sha512|shasum|gpg|--check|checksum" scripts/build-extensions.sh || echo "(sem verificação de integridade em NENHUM download)"
```

**Expected result:** `(sem verificação de integridade em NENHUM download)`.

### Step 3 — The artifact is executed

```bash
grep -rn 'require("dkjson")' src models
grep -nE "LUV_TAG|LUAZIP_TAG|SLAXML_TAG" scripts/versions.env
```

**Expected result:** `require("dkjson")` in `logger.lua`/`listing.lua` and movable git tags in `versions.env`.

### Step 4 — Container runs as root

```bash
grep -nE "^USER|^HEALTHCHECK" Dockerfile || echo "(sem USER e sem HEALTHCHECK -> roda como root)"
trivy config --severity HIGH,LOW Dockerfile 2>/dev/null | grep -E "AVD-DS" || echo "(trivy indisponível)"
```

**Expected result:** `(sem USER e sem HEALTHCHECK -> roda como root)` and the `AVD-DS-0002` / `AVD-DS-0026` findings.

> **Screenshot 2 (`images/poc-13-dockerfile-root.png`):** the Dockerfile grep confirming there is no `USER` (and the trivy findings if available).

### Step 5 — Mutable installer reference

```bash
grep -nE "raw.githubusercontent.com|curl .*\| *bash" scripts/install.sh
```

**Expected result:** the `GITHUB_RAW=.../main` reference and the documented `curl … | bash` line.

### Step 6 — Expected fix

```text
a) dkjson over HTTPS:  https://dkolf.de/dkjson-lua/dkjson-${DKJSON_VERSION}.lua
b) pin + verify:       echo "<sha256>  $OUT/dkjson.lua" | sha256sum -c -
c) git deps by COMMIT (not tag); archives against published hashes
d) Dockerfile:         RUN useradd -r -u 10001 specc ; USER specc ; HEALTHCHECK CMD specc --version
```

> **Screenshot 3 (`images/poc-13-supplychain-run.png`):** the packaged `poc.sh` run showing the full evidence (steps 1–5).

### Notes and limitations

- Demonstrating actual substitution requires an on-path network position (for the HTTP download) or the ability to repoint a mutable ref; the advisory demonstrates the **absence of integrity controls**.
- This is a set of pipeline weaknesses rather than a single request-triggered exploit; **no standalone CVE is requested** for the integrity chain as a whole.
- Do not run this against systems you do not own or are not authorized to test.

## 9. Reproduction steps (summary)

1. Inspect `scripts/build-extensions.sh` for downloads lacking checksum/signature verification and note the plaintext `http://` fetch for `dkjson`.
2. Inspect `scripts/install.sh` for `curl … | bash` from `raw.githubusercontent.com/.../main`.
3. Run `trivy config Dockerfile` (or the grep) to reproduce the root/no-`HEALTHCHECK` findings.
4. Confirm that no hash pinning is applied to the fetched artifacts.

## 10. Mitigation

- Fetch every dependency over HTTPS and verify a pinned checksum or signature before use.
- Pin downloads to immutable commit SHAs rather than tags or the `main` branch.
- Avoid `curl … | bash`; download, verify, and then execute the installer.
- Add a non-root `USER` and a `HEALTHCHECK` to the container image.
- Generate an SBOM of the build artifact and scan it for known-vulnerable components.

## 11. Fix

Recommended change: use HTTPS and verify a pinned hash; run the image as a non-root user.

```bash
# Require HTTPS and verify a pinned checksum before using the file
DKJSON_SHA256="<pinned sha256 of dkjson-${DKJSON_VERSION}.lua>"
curl -fsSL "https://dkolf.de/dkjson-lua/dkjson-${DKJSON_VERSION}.lua" -o "$OUT/dkjson.lua"
echo "${DKJSON_SHA256}  $OUT/dkjson.lua" | sha256sum -c -
```

```dockerfile
# ... after installing runtime dependencies ...
RUN useradd -r -u 10001 specc
USER specc
HEALTHCHECK CMD specc --version || exit 1
```

Pin git dependencies to full commit SHAs (not tags) and verify downloaded archives against published hashes.

### Implemented change

[to be completed]

## 12. Detection and indicators

- Build logs showing `http://` downloads or downloads without a checksum step.
- `curl … | bash` invocations and references to mutable branches such as `main`.
- Container images built without a `USER` directive or `HEALTHCHECK`.
- Git dependencies fetched by tag rather than by commit SHA.

### Example log search

```bash
# Find plaintext or unpinned downloads in the build scripts
grep -rnE 'curl .*"http://|curl .*"\$' scripts/ 2>/dev/null
# Check the image for a non-root user and a healthcheck
grep -rnE '^(USER|HEALTHCHECK)' Dockerfile 2>/dev/null || echo "no USER/HEALTHCHECK"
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

- CWE-494 — Download of Code Without Integrity Check: https://cwe.mitre.org/data/definitions/494.html
- CWE-1104 — Use of Unmaintained Third Party Components: https://cwe.mitre.org/data/definitions/1104.html
- CAPEC-184 — Software Integrity Attack: https://capec.mitre.org/data/definitions/184.html
- CAPEC-538 — Open-Source Library Manipulation: https://capec.mitre.org/data/definitions/538.html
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
