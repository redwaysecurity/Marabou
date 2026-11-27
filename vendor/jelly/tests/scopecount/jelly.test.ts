import {execFileSync} from "child_process";
import fs from "fs";
import os from "os";
import path from "path";

/**
 * The "Analyzed packages" summary figure.
 *
 * It used to be `GlobalState.packageInfos.size`, which counts packages REACHED —
 * `reachedFile` registers a PackageInfo before it consults the scope, so a package
 * whose every module the scope excluded lands in that map all the same. The label
 * therefore reported a number the data did not support, and the gap is large:
 * measured on react_native_vuln with `--include-packages axios`, 2 packages really
 * contributed the 110 analyzed files (the app and axios, 55 each) against 13
 * reached without `--approx` and 53 with it.
 *
 * The fixture is materialized at run time rather than committed, because
 * `vendor/jelly/.gitignore` excludes `node_modules/` and the whole point here is to
 * have a dependency that is reached and then excluded.
 */
describe("tests/scopecount", () => {
    const bin = path.resolve(__dirname, "../../lib/main.js");
    let app: string;

    beforeAll(() => {
        if (!fs.existsSync(bin))
            throw new Error(`${bin} is missing — run \`npm run build\` first`);
        app = fs.mkdtempSync(path.join(os.tmpdir(), "jelly-scopecount-"));
        fs.writeFileSync(path.join(app, "package.json"), JSON.stringify({name: "app", version: "1.0.0"}));
        fs.writeFileSync(path.join(app, "index.js"), `const dep = require("dep");\nmodule.exports = function () { return dep(); };\n`);
        const dep = path.join(app, "node_modules", "dep");
        fs.mkdirSync(dep, {recursive: true});
        fs.writeFileSync(path.join(dep, "package.json"), JSON.stringify({name: "dep", version: "1.0.0", main: "index.js"}));
        fs.writeFileSync(path.join(dep, "index.js"), `module.exports = function () { return 1; };\n`);
    });
    afterAll(() => fs.rmSync(app, {recursive: true, force: true}));

    function summary(extra: Array<string>): string {
        // The entry file goes BEFORE the trailing options: --include-packages is
        // variadic and would otherwise swallow it ("No files to analyze").
        const out = execFileSync(process.execPath, [
            bin, "-b", app, "--no-tty", "--no-print-progress", "--loglevel", "info",
            path.join(app, "index.js"), ...extra,
        ], {encoding: "utf8", timeout: 60_000});
        const line = out.split("\n").find(l => l.includes("Analyzed packages:"));
        if (!line) throw new Error(`no summary line in:\n${out}`);
        return line;
    }

    test("counts packages that contributed an analyzed module, not packages reached", () => {
        // `dep` IS reached — the require resolves and its PackageInfo is created —
        // but the scope keeps every one of its modules out of the analysis. Only the
        // app package contributed anything.
        //
        // --include-packages, not --ignore-dependencies: the latter never resolves
        // the dependency at all (it builds the <dep> access path from the import
        // string), so it produces no reached-but-excluded package to count.
        expect(summary(["--include-packages", "app"])).toContain("Analyzed packages: 1 (reached: 2)");
    });

    test("reports the reached count alongside, because the GAP is the diagnosis", () => {
        // A jump in this number is exactly what a scope leak looks like, and under
        // --approx the interpreter reports every module it executed, so the reached
        // count climbs while nothing extra is analyzed. Printing one number under the
        // other's name made a correct run indistinguishable from a broken one.
        const line = summary(["--include-packages", "app"]);
        expect(line).toMatch(/Analyzed packages: 1 \(reached: 2\), modules: 1,/);
    });

    test("omits the suffix when nothing was excluded — the two counts agree", () => {
        const line = summary([]);
        expect(line).toContain("Analyzed packages: 2,");
        expect(line).not.toContain("reached:");
    });
});
