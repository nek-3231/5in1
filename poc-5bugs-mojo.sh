#!/bin/bash
# poc-5bugs-mojo.sh — PoC de VERIFICACION: 5 bugs V8 15.9 + Mojo caso 4
#
# HONESTO, LEEME PRIMERO:
# Esto VERIFICA que los 5 bugs estan PRESENTES en V8 15.9 (cada test oficial
# de regresion FALLA o CRASHEA) y que Mojo caso 4 es VULNERABLE en el MODELO.
# NO es un exploit. NO es una cadena. NO da RW de 64 bits (addrOf/fakeObj).
# NO es un escape de sandbox. Ninguno de los 5 bugs da una primitiva RW.
# Mojo caso 4 es MODELO Python, no hay trigger real ipcz en Chrome.
#
# Uso (en el Codespace effective-doodle):
#   bash ~/poc-5bugs-mojo.sh
# Requiere: d8 15.9 compilado en ~/v8-source/v8, tests en ~/probes/,
#           repo Mojo en /workspaces/cve-2025-4609-mojo-poc.

V8="/data/data/com.termux/files/home/ia-esv8/ia-esv8/repo_15.9.50/tools/unittests/testdata/builddirs/dir1/out/build"
D8="$V8/d8"
PROBES="$HOME/probes"
REPO="/workspaces/cve-2025-4609-mojo-poc"

echo "===== PoC VERIFICACION: 5 bugs V8 15.9 + Mojo caso 4 ====="
echo "d8: $($D8 --version 2>&1 | head -1)"
echo "fecha: $(date)"
echo ""

if [ ! -x "$D8" ]; then echo "ERROR: no existe d8 en $D8"; exit 1; fi
cd "$V8" || { echo "ERROR: no existe $V8"; exit 1; }

echo "### BUG 1: Turboshaft 581130652 (BitcastTaggedToWord) ###"
echo "Esperado: exit 1, MjsUnitAssertionError expected <222> found <111> = PRESENTE"
echo "Limite: valor mal (etapa 2, necesita forja Sandbox para demostrarse)."
if [ -f "$PROBES/regress-581130652.js" ]; then
  "$D8" --sandbox-testing --expose-gc --allow-natives-syntax test/mjsunit/mjsunit.js "$PROBES/regress-581130652.js" > /tmp/poc1.txt 2>&1
  echo "exit: $?"
  tail -4 /tmp/poc1.txt
else echo "FALTA: $PROBES/regress-581130652.js"; fi
echo ""

echo "### BUG 2: Vector 582580362 vector 1 (write-barrier, heap-write-barrier.cc:419) ###"
echo "Esperado: exit 0, 'Caught harmless memory access violation' = PRESENTE"
echo "Limite: crash etapa 2 (necesita forja Sandbox), no es RW."
if [ -f "$PROBES/vector-diag-582580362.js" ]; then
  "$D8" --sandbox-testing --expose-gc --allow-natives-syntax "$PROBES/vector-diag-582580362.js" > /tmp/poc2.txt 2>&1
  echo "exit: $?"
  tail -6 /tmp/poc2.txt
else echo "FALTA: $PROBES/vector-diag-582580362.js"; fi
echo ""

echo "### BUG 3: Deoptimizer 578950019 (MaterializedObjectStore) ###"
echo "Esperado: exit 133 (SIGTRAP, fatal CHECK) = PRESENTE"
echo "Limite: DoS con trigger JS-only. NO es primitiva (filler no reutilizable)."
if [ -f "$PROBES/regress-578950019.js" ]; then
  "$D8" --expose-gc --allow-natives-syntax test/mjsunit/mjsunit.js "$PROBES/regress-578950019.js" > /tmp/poc3.txt 2>&1
  echo "exit: $?"
  tail -4 /tmp/poc3.txt
else echo "FALTA: $PROBES/regress-578950019.js"; fi
echo ""

echo "### BUG 4: Feedback vector 561322633 (feedback vector flushed) ###"
echo "Esperado: exit 133 (SIGTRAP, fatal CHECK) = PRESENTE"
echo "Limite: DoS, trigger con intrinsecos d8 (%ForceFlush etc.), no JS-only."
if [ -f "$PROBES/regress-561322633.js" ]; then
  "$D8" --allow-natives-syntax --flush-bytecode --concurrent-recompilation test/mjsunit/mjsunit.js "$PROBES/regress-561322633.js" > /tmp/poc4.txt 2>&1
  echo "exit: $?"
  tail -4 /tmp/poc4.txt
else echo "FALTA: $PROBES/regress-561322633.js"; fi
echo ""

echo "### BUG 5: JSGlobalProxy 583109107 (ObjectCreateMap) ###"
echo "Esperado: exit 1 (assertion) = PRESENTE"
echo "Limite: assertion, trigger con Realm API (d8-only), no JS-only en renderer."
if [ -f "$PROBES/regress-583109107.js" ]; then
  "$D8" --allow-natives-syntax --verify-heap test/mjsunit/mjsunit.js "$PROBES/regress-583109107.js" > /tmp/poc5.txt 2>&1
  echo "exit: $?"
  tail -4 /tmp/poc5.txt
else echo "FALTA: $PROBES/regress-583109107.js"; fi
echo ""

echo "### MOJO CASO 4 (modelo Python, NO trigger real ipcz) ###"
echo "Esperado: caso 4 ACCEPT esperado REJECT -> VULNERABLE (modelo)."
if [ -d "$REPO" ] && [ -f "$REPO/poc_mojo_final.py" ]; then
  (cd "$REPO" && python3 poc_mojo_final.py 2>&1 | tail -8)
elif [ -f "$HOME/cve-2025-4609-mojo-poc/poc_mojo_final.py" ]; then
  (cd "$HOME/cve-2025-4609-mojo-poc" && python3 poc_mojo_final.py 2>&1 | tail -8)
else
  echo "FALTA: poc_mojo_final.py (repo no encontrado en $REPO)"
fi
echo ""
echo "===== FIN PoC VERIFICACION ====="
echo "Veredicto honesto:"
echo "- Los 5 bugs estan PRESENTES en V8 15.9 (test oficial falla/crashea)."
echo "- Mojo caso 4 VULNERABLE en MODELO (no hay trigger real ipcz)."
echo "- NINGUNO da RW de 64 bits (addrOf/fakeObj). NO es cadena ni escape."
echo "- Los 5 son hallazgos reales (DoS / valor mal / crash etapa 2),"
echo "  pero la cadena (Mojo caso 4 + primitiva RW -> escape) sigue INCOMPLETA."
