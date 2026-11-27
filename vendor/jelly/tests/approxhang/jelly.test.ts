import {spawn} from "child_process";
import fs from "fs";
import os from "os";
import path from "path";

/**
 * The approximate-interpretation watchdog.
 *
 * Runs the real binary in a subprocess, because the behaviour under test IS the
 * process boundary: the interpreter is a forked child, and the bug was that
 * `ProcessManager.execute()` awaited a reply the child could no longer send. The
 * 'exit'/'error' handlers added earlier cover the child DYING; nothing covered it
 * staying alive and making no progress, which is what a force-executed function
 * doing unbounded NATIVE work looks like (see the fixture).
 */
describe("tests/approxhang", () => {
    const bin = path.resolve(__dirname, "../../lib/main.js");
    const basedir = path.resolve(__dirname);
    const entry = path.join(basedir, "index.js");
    let tmp: string;

    beforeAll(() => {
        tmp = fs.mkdtempSync(path.join(os.tmpdir(), "jelly-approxhang-"));
        if (!fs.existsSync(bin))
            throw new Error(`${bin} is missing — run \`npm run build\` first`);
    });
    afterAll(() => fs.rmSync(tmp, {recursive: true, force: true}));

    /**
     * Run the binary, killing the whole PROCESS GROUP on timeout.
     *
     * Not `execFileSync`'s own `timeout`, and the difference is the entire subject of
     * this file: that timeout signals the direct child only. Jelly forks the
     * interpreter, so killing Jelly leaves the interpreter reparented to init and
     * still spinning — which is exactly the leak observed, two orphans at 135 MB
     * apiece an hour after the suite finished. `detached: true` puts the tree in its
     * own group so a negative pid reaches all of it, the same reason Marabou spawns
     * Jelly detached in `src/reachability/jelly/adapter.ts`.
     */
    function run(extra: Array<string>, timeoutMs: number): Promise<{code: number | null, out: string}> {
        const cg = path.join(tmp, `cg-${extra.join("_").replace(/\W+/g, "")}.json`);
        return new Promise(resolve => {
            const child = spawn(process.execPath, [
                bin, "-b", basedir, "-j", cg, "--no-tty", "--no-print-progress",
                "--loglevel", "info", "--approx", ...extra, entry,
            ], {stdio: ["ignore", "pipe", "pipe"], detached: true});
            let out = "";
            child.stdout.on("data", (b: Buffer) => out += b.toString());
            child.stderr.on("data", (b: Buffer) => out += b.toString());
            let timedOut = false;
            const timer = setTimeout(() => {
                timedOut = true;
                try {
                    process.kill(-child.pid!, "SIGKILL"); // the GROUP: jelly AND the interpreter
                } catch {
                    // already gone
                }
            }, timeoutMs);
            child.on("exit", (code) => {
                clearTimeout(timer);
                resolve({
                    code: timedOut ? null : code,
                    out: out + (fs.existsSync(cg) ? "\nCALLGRAPH_WRITTEN" : ""),
                });
            });
        });
    }

    test("abandons a module whose interpretation makes no progress, and still finishes", async () => {
        const {code, out} = await run(["--approx-module-timeout", "5"], 60_000);
        expect(code).toBe(0);
        // The diagnosis names the module and the budget, and says what was lost —
        // the death is otherwise invisible, since the analysis succeeds.
        expect(out).toContain("per-module budget");
        expect(out).toContain("index.js");
        // The whole point: the static analysis is NOT thrown away with the
        // interpreter. Before, an external kill was the only way out and it took
        // the completed call graph with it.
        expect(out).toContain("CALLGRAPH_WRITTEN");
    }, 90_000);

    test("without the watchdog the same input never returns", async () => {
        // Pins that the fixture really does reproduce the hang, so the test above
        // is not passing for some unrelated reason. `execFileSync`'s own timeout
        // kills it; a healthy run of this fixture takes about 5 s.
        const {code} = await run(["--approx-module-timeout", "0"], 25_000);
        expect(code).not.toBe(0);
    }, 60_000);

    test("the PHASE budget stops interpretation cleanly, without reporting a hang", async () => {
        // Different event, different message: nothing broke, we simply stopped
        // spending time. Reporting it as a livelock would send a reader hunting a
        // hang that never happened.
        const {code, out} = await run(["--approx-timeout", "3", "--approx-module-timeout", "0"], 60_000);
        expect(code).toBe(0);
        expect(out).toContain("budget of 3s spent");
        expect(out).not.toContain("per-module budget");
        expect(out).toContain("CALLGRAPH_WRITTEN");
    }, 90_000);
});
