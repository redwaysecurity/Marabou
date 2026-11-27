import {execFileSync} from "child_process";
import fs from "fs";
import os from "os";
import path from "path";

/**
 * Timer callbacks receive the timer's extra arguments. For `setTimeout` and
 * `setInterval` those start after the delay (index 2), but for `setImmediate` they
 * start right after the callback (index 1). Upstream sliced from 2 for all three,
 * so `setImmediate(cb, first, second)` bound `second` to `cb`'s first parameter and
 * lost `first` — a wrong value-flow edge, which a data-flow consumer (Marabou's
 * taint pass) turns into a missed or spurious flow.
 *
 * Asserted through the call graph: `a.hit()` inside the callback must reach
 * `first.hit` (line 2), never `second.hit` (line 3).
 */
describe("tests/setimmediate", () => {
    const bin = path.resolve(__dirname, "../../lib/main.js");
    const basedir = path.resolve(__dirname);
    let tmp: string;

    beforeAll(() => {
        if (!fs.existsSync(bin))
            throw new Error(`${bin} is missing — run \`npm run build\` first`);
        tmp = fs.mkdtempSync(path.join(os.tmpdir(), "jelly-setimmediate-"));
    });
    afterAll(() => fs.rmSync(tmp, {recursive: true, force: true}));

    function calleeLinesOf(callerStartLine: number): Array<number> {
        const cg = path.join(tmp, "cg.json");
        execFileSync(process.execPath, [
            bin, "-b", basedir, "--no-tty", "--no-print-progress", "-j", cg,
            path.join(basedir, "index.js"),
        ], {encoding: "utf8", timeout: 120_000, stdio: ["ignore", "pipe", "pipe"]});
        const json = JSON.parse(fs.readFileSync(cg, "utf8"));
        const line = (loc: string) => Number(loc.split(":")[1]);
        const callSites = Object.entries(json.calls as Record<string, string>)
            .filter(([, loc]) => line(loc) === callerStartLine)
            .map(([i]) => Number(i));
        return (json.call2fun as Array<[number, number]>)
            .filter(([c]) => callSites.includes(c))
            .map(([, f]) => line(json.functions[f]))
            .sort();
    }

    test("setImmediate passes its first extra argument to the callback's first parameter", () => {
        expect(calleeLinesOf(5)).toEqual([2]);
    });

    test("setTimeout still skips the delay argument", () => {
        expect(calleeLinesOf(8)).toEqual([2]);
    });
});
