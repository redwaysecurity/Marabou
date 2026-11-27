/**
 * GUARD DO APPROX — transforma um abort nativo do Node em exceção capturável.
 *
 * A interpretação aproximada do Jelly (`--approx`) força a execução de funções
 * nunca visitadas, passando um Proxy universal (`approx/proxy.js#theProxy`) onde
 * não sabe o valor real. Esse proxy responde QUALQUER propriedade com um callable
 * — inclusive `.filename`. Quando ele chega como `parent` em
 * `Module._resolveFilename`, o Node lê `parent.filename`, obtém algo truthy e
 * não-string, passa pelo próprio guard (`if (!parentPath)`) e cai no
 * `CHECK(args[0]->IsString())` de `GetNearestParentPackageJSON` — que ABORTA o
 * processo (SIGABRT), sem exceção que o `handleException` do approx possa pegar.
 *
 * Repro mínimo (8 linhas, sem Jelly):
 *   Module._resolveFilename('some-package', theProxy, false)   // → SIGABRT
 *
 * Na opencollective-frontend a rota é o Sentry: `require-in-the-middle` patcha
 * `process.getBuiltinModule` e repassa o próprio `this` como parent
 * (`patchedRequire.call(this, arguments, true)`), mas a causa é o proxy, não o
 * Sentry — qualquer caminho que entregue o proxy como parent aborta igual.
 *
 * O guard só intervém num estado que NUNCA teria resolução válida (um parent cujo
 * `filename` não é string nem ausente) e o converte em MODULE_NOT_FOUND, que o
 * approx já sabe tratar. Não altera nenhuma resolução que hoje funciona.
 *
 * Injetado via NODE_OPTIONS=--require, que os `fork()` do ProcessManager herdam.
 */
const Module = require('node:module');

const origResolveFilename = Module._resolveFilename;
Module._resolveFilename = function (request, parent, ...rest) {
  if (parent) {
    let filename;
    // Ler a propriedade de um proxy pode ele mesmo lançar; tratar como suspeito.
    try {
      filename = parent.filename;
    } catch {
      filename = undefined;
    }
    if (filename !== undefined && filename !== null && typeof filename !== 'string') {
      const e = new Error(`Cannot find module '${request}'`);
      e.code = 'MODULE_NOT_FOUND';
      throw e;
    }
  }
  return origResolveFilename.call(this, request, parent, ...rest);
};

/**
 * MEASUREMENT SEAM (only under MARABOU_CPU_PROF=1). Jelly's ProcessManager stops the
 * approx child with SIGTERM (`approx/processmanager.ts#stop`), and Node's DEFAULT
 * handler kills the process without flushing a `--cpu-prof` profile — so the very
 * process we want to measure would never produce a `.cpuprofile`. Verified both
 * ways: killed by SIGTERM, no file appears; exiting via `process.exit`, it does.
 * Exiting explicitly is what writes it.
 *
 * Outside the env var nothing changes: signal handling stays exactly as Node's.
 */
if (process.env.MARABOU_CPU_PROF) {
  process.on('SIGTERM', () => process.exit(0));
}
