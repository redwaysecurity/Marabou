import {execFileSync} from "child_process";
import fs from "fs";
import os from "os";
import path from "path";

/**
 * Regression test for the Blob/File/URL sandbox stubs (fork delta 4).
 *
 * The fixture's exported functions construct `Blob`/`File` and call
 * `URL.createObjectURL` on values approximate interpretation replaces with its
 * universal proxy. Without the stubs the forced execution aborts inside native code
 * (SIGABRT) and no call graph is written. The fixture existed with no test running
 * it; this runs the real binary with `--approx` and requires a clean exit and output.
 */
describe("tests/approxblob", () => {
    const bin = path.resolve(__dirname, "../../lib/main.js");
    const basedir = path.resolve(__dirname);
    let tmp: string;

    beforeAll(() => {
        if (!fs.existsSync(bin))
            throw new Error(`${bin} is missing — run \`npm run build\` first`);
        tmp = fs.mkdtempSync(path.join(os.tmpdir(), "jelly-approxblob-"));
    });
    afterAll(() => fs.rmSync(tmp, {recursive: true, force: true}));

    test("force-executing Blob/File/URL code with --approx exits cleanly and writes a call graph", () => {
        const cg = path.join(tmp, "cg.json");
        execFileSync(process.execPath, [
            bin, "-b", basedir, "--no-tty", "--no-print-progress", "--approx", "-j", cg,
            path.join(basedir, "index.js"),
        ], {encoding: "utf8", timeout: 120_000, stdio: ["ignore", "pipe", "pipe"]});
        const json = JSON.parse(fs.readFileSync(cg, "utf8"));
        expect(Object.keys(json.functions).length).toBeGreaterThan(0);
    });
});
