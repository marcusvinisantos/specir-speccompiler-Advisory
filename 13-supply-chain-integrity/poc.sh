#!/usr/bin/env bash
# =============================================================================
# SpecCompiler — PoC: supply-chain integrity failures + root container
# CWE-494 / CWE-1104 (advisory: 13-supply-chain-integrity)
#
# Static evidence of the build/install/distribution pipeline weaknesses:
# a plaintext HTTP download that is later executed as Lua, downloads without
# checksum verification, movable git refs, and a container with no non-root USER.
# No exploit is run; this inspects the artifacts. Use ONLY in an authorized lab.
#
#   SPECCOMPILER_HOME=/path/SpecCompiler bash poc.sh
# =============================================================================
set -euo pipefail

: "${SPECCOMPILER_HOME:?export SPECCOMPILER_HOME=<checkout do commit vulnerável>}"
cd "$SPECCOMPILER_HOME"

hr(){ printf '\n\033[1;36m== %s ==\033[0m\n' "$1"; }
ok(){ printf '\033[1;32m[!]\033[0m %s\n' "$1"; }

hr "0. Revisão"
git rev-parse HEAD

hr "1. Download em HTTP CLARO (sem TLS)"
grep -n "http://" scripts/build-extensions.sh || echo "(nenhum http:// encontrado)"
echo "--- canal é texto claro? ---"
if command -v curl >/dev/null 2>&1; then
  curl -sSI "http://dkolf.de/dkjson-lua/dkjson-2.8.lua" 2>&1 | head -1 || echo "(curl falhou)"
else
  echo "(curl ausente)"
fi
ok "dkjson.lua é buscado via http:// e depois carregado como Lua."

hr "2. Nenhuma verificação de integridade (checksum/assinatura)"
grep -nE "sha256|sha512|shasum|gpg|--check|checksum" scripts/build-extensions.sh || echo "(sem verificação de integridade em NENHUM download)"

hr "3. O artefato é EXECUTADO em runtime"
grep -rn 'require("dkjson")' src models || echo "(não encontrado)"
echo "--- deps por tag móvel / commit? (versions.env) ---"
grep -nE "LUV_TAG|LUAZIP_TAG|SLAXML_TAG|AMATH_COMMIT|SHA2_COMMIT" scripts/versions.env

hr "4. Contêiner roda como ROOT (sem USER) e sem HEALTHCHECK"
grep -nE "^USER|^HEALTHCHECK" Dockerfile || echo "(sem USER e sem HEALTHCHECK -> roda como root)"
ok "trivy: AVD-DS-0002 (HIGH, non-root) e AVD-DS-0026 (LOW, HEALTHCHECK)."
if command -v trivy >/dev/null 2>&1; then
  echo "--- trivy Dockerfile ---"
  trivy config --severity HIGH,LOW "$SPECCOMPILER_HOME/Dockerfile" 2>/dev/null | grep -E "AVD-DS|Tests|FAILURES" | head || true
else
  echo "(trivy não instalado — evidência por grep acima)"
fi

hr "5. install.sh faz 'curl | bash' de ref mutável (main)"
grep -nE "raw.githubusercontent.com|curl .*\| *bash" scripts/install.sh || echo "(não encontrado)"

hr "6. Correção esperada (o que falta hoje)"
echo "  a) dkjson por HTTPS:  https://dkolf.de/dkjson-lua/dkjson-\${DKJSON_VERSION}.lua"
echo "  b) pin + verificar:   echo \"<sha256>  \$OUT/dkjson.lua\" | sha256sum -c -"
echo "  c) deps git por COMMIT (não tag) e archives com hash publicado"
echo "  d) Dockerfile:        RUN useradd -r -u 10001 specc ; USER specc ; HEALTHCHECK CMD specc --version"

hr "Done"
echo "Evidências: scripts/build-extensions.sh:94, scripts/install.sh, Dockerfile (sem USER)."
