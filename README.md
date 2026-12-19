===============================================================================
 SpecCompiler (SpecIR) - Security Advisories
 Repository: specir-speccompiler-Advisory
 Researcher: Marcus Santos (M4r7vini) - marcus.vini.gyn@gmail.com
 Analyzed version: commit 5a3129f04436922bed55624963f3fdf6e1f86afa (main, 2026-10-21)
 Affected: v0.7 and earlier
 Vendor: https://github.com/SpecIR/SpecCompiler
===============================================================================

OVERVIEW
--------
This repository holds the security advisories and proof-of-concept scripts for
findings identified in SpecCompiler. Each finding lives in its own folder with
an advisory.md, a poc.sh (or exploit-poc-*.sh), and images/.

Not every folder is intended for a CVE request. This file lists which findings
ARE going to be submitted to VulDB (as CVE requests) and which are NOT (filed as
hardening / defense-in-depth, or folded into another finding).

IMPORTANT - DISCLOSURE ORDER (read before submitting anything)
--------------------------------------------------------------
Coordinated disclosure comes FIRST. Per VulDB's own submission policy, it is the
submitter's job to contact the vendor before disclosure. For every item below:
  1. Contact the maintainer privately first (GitHub "Report a vulnerability" in
     the repo's Security tab, or the maintainer e-mail from recent commits).
  2. Record the date of first contact in each advisory (sections 13 and 14).
  3. Give a disclosure deadline (e.g. 90 days).
  4. Confirm there is no existing/in-progress CVE (search cve.org and vuldb.com).
  5. Only then request the CVE at VulDB.
Do NOT submit to VulDB with the timeline/vendor-communication sections still empty.


===============================================================================
 TO BE SUBMITTED TO VULDB  (CVE requested)
===============================================================================

[SUBMIT-1]  01-include-path-traversal   (+ write-side: 05)
  Title   : Path traversal / arbitrary file read & write via project.yaml paths
  CWE     : CWE-22 / CWE-73
  CVSS    : 5.5  (AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N) - Medium
  Vector  : include directive reads files outside the project (read side);
            outputs[].path writes files outside the project (write side, folder 05).
  Note    : Submit as ONE CVE. Folder 05 (output path) is the write-side of the
            same root cause and is folded in here, not submitted separately.
  Status  : Confirmed end-to-end.

[SUBMIT-2]  02-preset-path-traversal-code-execution
  Title   : Arbitrary Lua code execution via docx.preset (loadfile traversal)
  CWE     : CWE-22 / CWE-94
  CVSS    : 7.8  (AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H) - High
  Status  : Confirmed end-to-end (code execution).

[SUBMIT-3]  03-local-model-code-execution
  Title   : Arbitrary Lua code execution via project-local model (template + require)
  CWE     : CWE-94 / CWE-706
  CVSS    : 7.8  (AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H) - High
  Status  : Confirmed. More reliable than SUBMIT-2 (no traversal, no DOCX output,
            triggers in container mode too).

[SUBMIT-4]  Stored / DOM XSS in generated HTML output  (CONSOLIDATED)
  Folders : 06-stored-xss-float-caption
            07-stored-xss-float-label
            08-stored-xss-raw-html-passthrough   (root cause / primary vector)
            09-javascript-uri-injection
            11-stored-xss-section-id
  Title   : Stored XSS in the generated HTML web app (multiple unescaped sinks
            + raw-HTML passthrough)
  CWE     : CWE-79
  CVSS    : 6.1  (AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N) - Medium (highest vector)
  Note    : Submit as ONE CVE listing these as vectors. 08 (raw HTML passthrough)
            is the root; 06/07/09/11 are additional unescaped sinks. Submitting
            five near-identical IDs would weaken the report.
  Status  : All five confirmed end-to-end (alert executes in browser).

[SUBMIT-5]  10-dom-xss-search
  Title   : Client-side DOM XSS in the search UI (search.js escapeHtml)
  CWE     : CWE-79
  CVSS    : 6.1  (AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N) - Medium
  Note    : Submit as its OWN CVE - distinct component (shipped JavaScript) and
            distinct fix from SUBMIT-4.
  Status  : Confirmed end-to-end (hover -> alert).

[SUBMIT-6]  13-supply-chain-integrity
  Title   : Supply-chain integrity failure (dkjson fetched over cleartext HTTP,
            then executed; no checksum; movable refs; root container)
  CWE     : CWE-494 / CWE-319
  CVSS    : 6.4  (AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:H/A:L) - Medium
  Note    : Single consolidated advisory; the dkjson cleartext-HTTP-then-execute
            item is the concrete, CVE-eligible vector.
  Status  : Confirmed (plaintext fetch + require; container runs as root).

[SUBMIT-7]  14-ssrf-remote-resources
  Title   : SSRF via remote resource fetching (--embed-resources / PlantUML includeurl)
  CWE     : CWE-918
  CVSS    : 4.3  (AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N) - Low
  Note    : Lowest priority of the submitted set, but reachable and reproduced
            (build fetched an arbitrary URL and embedded the response).
  Status  : Confirmed end-to-end.

[SUBMIT-8]  12-command-injection-command-exists
  Title   : OS command injection in task_runner.command_exists (sh -c concatenation)
  CWE     : CWE-78
  CVSS    : 7.8  (AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H) - High (if reachable)
  Note    : LATENT at the analyzed commit - every current caller passes a constant
            ("plantuml", "mmdc", ...), so there is no attacker-controlled input
            reaching the sink today. The command-execution primitive is proven in
            the lab. When submitting, be explicit that it is latent/defense-in-depth;
            a CNA may question the current attack vector. The 7.8 is the conditional
            "if a caller forwards untrusted input" score, not the current state.
  Status  : Primitive confirmed; reachability latent.

Submission summary: 8 CVE requests.
  High   : SUBMIT-2, SUBMIT-3, SUBMIT-8 (SUBMIT-8 conditional/latent)
  Medium : SUBMIT-1, SUBMIT-4, SUBMIT-5, SUBMIT-6
  Low    : SUBMIT-7

Folded, not a separate submission:
  05-output-path-traversal -> folded into SUBMIT-1 (write side of the same root
  cause; do not request a separate CVE for it).


===============================================================================
 LAYOUT
===============================================================================
  NN-<slug>/
    advisory.md          - the advisory (summary, CVSS, evidence, PoC, fix)
    poc.sh | exploit-*.sh - reproduction script
    images/              - screenshots referenced by the advisory

All reproduction is for an isolated, authorized lab only. See each advisory's
"Legal notice" section.
