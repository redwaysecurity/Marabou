import {execFileSync} from "child_process";
import fs from "fs";
import os from "os";
import path from "path";

/**
 * Allocation sites that carry more than one token under the same hints key.
 *
 * `Patching.registerAllocationSite` keys on `${loc}:${type}`, and `type` is one of
 * the five buckets the hints protocol shares with the interpreter ("Object",
 * "Array", "Function", "Class", "Prototype"). The analysis's `ObjectKind` is finer,
 * so Promise, Error, Map, Set, RegExp and Date all collapse into "Object" — and
 * `returnPromiseIterator` creates two such tokens at one call node.
 *
 * The collapse is not a bookkeeping mistake on either side: the interpreter cannot
 * separate them either (`typeof aPromise === "object"`), so the relation is 1:N by
 * construction and the map has to be able to hold it. It used to be single-valued,
 * which made the surviving token depend on traversal order, and reported the
 * situation as an error the caller could do nothing about.
 *
 * Runs the real binary because `registerAllocationSite` is driven by the solver;
 * reproducing it in-process would mean building a Solver and a GlobalState by hand.
 */
describe("tests/tokenbucket", () => {
    const bin = path.resolve(__dirname, "../../lib/main.js");
    const basedir = path.resolve(__dirname);
    let tmp: string;

    beforeAll(() => {
        if (!fs.existsSync(bin))
            throw new Error(`${bin} is missing — run \`npm run build\` first`);
        tmp = fs.mkdtempSync(path.join(os.tmpdir(), "jelly-tokenbucket-"));
    });
    afterAll(() => fs.rmSync(tmp, {recursive: true, force: true}));

    function run(): {out: string, patching: any} {
        const diag = path.join(tmp, "diag.json");
        const out = execFileSync(process.execPath, [
            bin, "-b", basedir, "--no-tty", "--no-print-progress", "--loglevel", "info",
            "--approx", "--diagnostics", "--diagnostics-json", diag,
            path.join(basedir, "index.js"),
        ], {encoding: "utf8", timeout: 120_000, stdio: ["ignore", "pipe", "pipe"]});
        return {out, patching: JSON.parse(fs.readFileSync(diag, "utf8")).patching};
    }

    test("holds every token at a shared key instead of keeping the last one", () => {
        const {patching} = run();
        // Two sites: Promise.allSettled (Promise + Object) and Promise.any
        // (Promise + Error). Both pairs share the "Object" bucket.
        expect(patching.ambiguousTokenKeys).toBe(2);
    });

    test("does not report the shared key as an error", () => {
        // It was `logger.error("token conflict ...")`, which is the wrong level for a
        // condition that is inherent to the protocol and that the caller cannot fix.
        // Under --loglevel info the situation must now be silent; the count above is
        // how it is surfaced instead.
        const {out} = run();
        expect(out).not.toContain("token conflict");
    });

    test("counts a shared key that no hint resolves as costing nothing", () => {
        // The two numbers answer different questions, and conflating them is what made
        // the old error misleading: the condition EXISTING (2 keys here) is not the
        // same as a hint running into it (0 resolutions here), and only the second one
        // trades any precision. On a real 2774-file app the figures were the same
        // shape — 1 key, 0 resolutions — i.e. the error was reported for a site that
        // never affected the analysis.
        const {patching} = run();
        expect(patching.ambiguousTokenResolutions).toBe(0);
    });
});
