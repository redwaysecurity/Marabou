import {execFileSync} from "child_process";
import fs from "fs";
import os from "os";
import path from "path";
import {convertTapirPatterns} from "../../src/patternmatching/patternloader";
import {validateVulnerabilities} from "../../src/typings/vulnerabilities";
import {packageNameOfSpecifier} from "../../src/misc/files";

/**
 * Regressions for small upstream (v0.13.0) bugs fixed in the fork — see
 * Docs/jelly-technical-reference.md §0.5 delta 15 in the Marabou repository.
 */
describe("tests/forkfixes", () => {
    const bin = path.resolve(__dirname, "../../lib/main.js");
    const basedir = path.resolve(__dirname);
    let tmp: string;

    beforeAll(() => {
        if (!fs.existsSync(bin))
            throw new Error(`${bin} is missing — run \`npm run build\` first`);
        tmp = fs.mkdtempSync(path.join(os.tmpdir(), "jelly-forkfixes-"));
    });
    afterAll(() => fs.rmSync(tmp, {recursive: true, force: true}));

    function run(args: Array<string>): string {
        return execFileSync(process.execPath, [bin, "-b", basedir, "--no-tty", "--no-print-progress", ...args],
            {encoding: "utf8", timeout: 120_000, stdio: ["ignore", "pipe", "pipe"]});
    }

    test("a private class method is not reported as a dynamic method name", () => {
        const out = run(["--warnings-unsupported", path.join(basedir, "app.js")]);
        expect(out).not.toContain("Dynamic method name");
    });

    test("an unresolved deep import of an included package is reported, not silently ignored", () => {
        const out = run(["--include-packages", "lodash", "--", path.join(basedir, "app.js")]);
        expect(out).toContain("Unable to resolve module 'lodash/does-not-exist'");
    });

    test("an explicitly given .ts file inside node_modules is analyzed", () => {
        const cg = path.join(tmp, "cg.json");
        const out = run(["-j", cg, path.join(basedir, "node_modules/tsdep/index.ts")]);
        expect(out).not.toContain("doesn't look like a JavaScript/TypeScript file");
        const json = JSON.parse(fs.readFileSync(cg, "utf8"));
        expect(json.files).toContain("node_modules/tsdep/index.ts");
    });

    test("packageNameOfSpecifier handles plain, deep and scoped specifiers", () => {
        expect(packageNameOfSpecifier("lodash")).toBe("lodash");
        expect(packageNameOfSpecifier("lodash/fp")).toBe("lodash");
        expect(packageNameOfSpecifier("@scope/pkg/sub/file")).toBe("@scope/pkg");
    });

    test("a TAPIR pattern that fails to parse keeps the result aligned with the input", () => {
        const res = convertTapirPatterns([
            {id: "1", pattern: "call <a>.("},
            {id: "2", pattern: "call <b>.x"},
        ] as any);
        expect(res).toHaveLength(2);
        expect(res[0]).toBeUndefined();
        expect(res[1]).toBeDefined();
    });

    test("a malformed descriptor is an error, not also a package-level warning", () => {
        const {errors, warnings} = validateVulnerabilities([{osv: {affected: []}}], "v.json");
        expect(errors).toHaveLength(1);
        expect(warnings.join("\n")).not.toContain("<unknown-vulnerability>");
    });
});
