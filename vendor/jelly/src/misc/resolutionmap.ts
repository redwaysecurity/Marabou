import {readFileSync} from "fs";
import {options} from "../options";
import logger from "./logger";

/**
 * Fork delta: module resolutions supplied by the caller (--resolution-map <file>).
 *
 * Jelly resolves a request the way Node (or the TypeScript compiler) does. An application
 * that is BUILT resolves more: bundler and tsconfig aliases, every condition of an
 * `exports` / `imports` map, the source of a workspace member whose build output is absent,
 * and the files a non-literal `import()` / `require()` can name. The caller computes those
 * and hands them over:
 *
 *   { "imports": { "<importer file>": { "<request>": ["<target file>", ...] } },
 *     "sites":   { "<importer file>": { "<line>:<column>": ["<target file>", ...] } } }
 *
 * Paths are absolute; a site is the start of the `require(...)` / `import(...)` call in Babel coordinates
 * (1-based line, 0-based column). The targets are ADDED to what Jelly resolves by itself,
 * never replace it, so the map can only add modules and edges.
 */
export type ResolutionMap = {
    imports?: Record<string, Record<string, Array<string>>>,
    sites?: Record<string, Record<string, Array<string>>>,
};

let loadedFrom: string | undefined;
let loaded: ResolutionMap | undefined;

export function getResolutionMap(): ResolutionMap | undefined {
    const file = options.resolutionMap;
    if (!file)
        return undefined;
    if (loadedFrom !== file) {
        loadedFrom = file;
        try {
            loaded = JSON.parse(readFileSync(file, "utf8")) as ResolutionMap;
        } catch (e) {
            logger.warn(`Warning: Unable to read resolution map ${file}: ${e}`);
            loaded = undefined;
        }
    }
    return loaded;
}
