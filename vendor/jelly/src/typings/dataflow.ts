/**
 * Value-flow (data-flow) graph produced by the static analysis.
 *
 * This is a serialization of the analysis *solution* — the fixpoint of the
 * constraint system — not a runtime execution trace. The analysis is
 * flow-insensitive and its ECMAScript model is intentionally not fully sound,
 * so an entry means "may", never "does":
 *
 *   - a `pointsTo` entry means "token T may flow into variable V"
 *   - a `subset` entry means "everything in V1 may also flow into V2"
 *
 * Absence of a relationship is therefore NOT proof that no such flow exists.
 *
 * Source locations use the same format as the call graph JSON
 * ("<file index>:<start line>:<start column>:<end line>:<end column>", with
 * 1-indexed columns), and `files` / `functions` are built in the same order as
 * in the call graph JSON, so a `dataflow.json` and a `callgraph.json` produced
 * by the same run share file indices and function indices. The two graphs are
 * kept separate on purpose: a call edge relates a caller to a callee, whereas a
 * value-flow edge relates a variable to a variable. A call may induce value
 * flow (arguments into parameters, return value out), but the relations are not
 * interchangeable and are not merged here.
 */
import {LocationJSON} from "../misc/util";

/**
 * Kinds of constraint variables, matching the class names in
 * analysis/constraintvars.ts.
 */
export type DataFlowVariableKind =
    "NodeVar" |
    "ObjectPropertyVar" |
    "FunctionReturnVar" |
    "ThisVar" |
    "ArgumentsVar" |
    "IntermediateVar" |
    "AncestorsVar" |
    "ReadResultVar";

/**
 * Kinds of tokens (abstract values), matching the class names in
 * analysis/tokens.ts. `AllocationSiteToken` and its subclasses are reported
 * using their `kind` field (e.g. "Object", "Array", "Promise") in `objectKind`.
 */
export type DataFlowTokenKind =
    "FunctionToken" |
    "AllocationSiteToken" |
    "NativeObjectToken" |
    "PackageObjectToken" |
    "AccessPathToken";

/**
 * A constraint variable — a "place" a value can be.
 */
export type DataFlowVariable = {

    /**
     * Which kind of constraint variable this is.
     */
    kind: DataFlowVariableKind,

    /**
     * Source location, when the variable is anchored at an AST node.
     * Absent for variables anchored at a token or package instead
     * (e.g. a property of a native object).
     */
    loc?: LocationJSON,

    /**
     * AST node type (e.g. "Identifier", "CallExpression") for variables
     * anchored at an AST node.
     */
    nodeType?: string,

    /**
     * Index into `functions` of the innermost enclosing function, when known.
     * For FunctionReturnVar/ThisVar/ArgumentsVar this is the function the
     * variable belongs to.
     */
    function?: number,

    /**
     * Index into `files` of the module this variable belongs to, when known.
     * Redundant with `loc` when `loc` is present, but also set for variables
     * that have no source location of their own.
     */
    file?: number,

    /**
     * Property name, for ObjectPropertyVar and ReadResultVar.
     */
    prop?: string,

    /**
     * Accessor kind, for ObjectPropertyVar ("get"/"set"; omitted for "normal").
     */
    accessor?: "get" | "set",

    /**
     * Index into `tokens` of the base object, for ObjectPropertyVar,
     * AncestorsVar and ReadResultVar. This is what makes a property flow
     * attributable to the object it was read from or written to.
     */
    base?: number,

    /**
     * Label, for IntermediateVar (e.g. "callee", "arguments").
     */
    label?: string,

    /**
     * Identifier name, when the variable is anchored at an Identifier node.
     * Consumers match variables by name as well as by location, and some of
     * Jelly's own variables (the module wrapper's `require`/`module`/`exports`/
     * `__filename`/`__dirname`) sit at a synthetic line 0 that corresponds to no
     * real source text, so the name is the only way to identify them.
     */
    name?: string,

    /**
     * Full internal string representation, as used in Jelly's own reports.
     * Provided as a stable human-readable fallback / debugging aid.
     */
    repr: string,
};

/**
 * A token — an abstract value.
 */
export type DataFlowToken = {

    kind: DataFlowTokenKind,

    /**
     * For AllocationSiteToken and PackageObjectToken: the object kind
     * ("Object", "Array", "Promise", "Prototype", ...).
     */
    objectKind?: string,

    /**
     * Source location of the origin: the allocation site for
     * AllocationSiteToken, the function for FunctionToken. Absent for tokens
     * with no syntactic origin (native objects, package objects, access paths).
     */
    loc?: LocationJSON,

    /**
     * Index into `functions`, for FunctionToken.
     */
    function?: number,

    /**
     * Index into `files` of the owning module, when known.
     */
    file?: number,

    /**
     * Name, for NativeObjectToken (e.g. "process", "Object.prototype").
     */
    name?: string,

    /**
     * Owning package as "name@version", for PackageObjectToken.
     */
    package?: string,

    /**
     * Access path, for AccessPathToken — the same syntax used by Jelly's API
     * usage patterns (e.g. "<lodash>.template"), plus the access path class.
     */
    accessPath?: string,
    accessPathKind?: string,

    /**
     * Full internal string representation.
     */
    repr: string,
};

export type DataFlowGraph = {

    /**
     * Schema version.
     *
     * 1 — initial.
     * 2 — adds `basedir` and `name`. Both are ADDITIVE: no field was removed or
     *     reinterpreted, so a version-1 consumer reads a version-2 artifact
     *     unchanged. A consumer that needs `basedir` should require version >= 2.
     */
    version: number,

    /**
     * The analysis root that `files` and `entries` are relative to: absolute and
     * symlink-free, exactly as `resolveBaseDir()` normalizes `options.basedir`.
     *
     * This is PROVENANCE, not a requirement for interpretation. Every path in
     * the artifact is stored relative to this root, so the artifact stays
     * relocatable: a consumer analyzing a copy of the tree at a different path
     * resolves the relative paths against its own root and ignores this field.
     * It records where the artifact was produced, which is what lets a consumer
     * re-attach AST nodes without being told the root out of band.
     */
    basedir: string,

    /**
     * Time stamp of creation.
     */
    time?: string,

    /**
     * Entry files (relative to basedir).
     */
    entries?: Array<string>,

    /**
     * If set to true, only files listed in 'files' have been analyzed.
     */
    ignoreDependencies?: boolean,

    /**
     * Packages selected for inclusion (default: all).
     */
    includePackages?: Array<string>,

    /**
     * Packages selected for exclusion (default: none).
     */
    excludePackages?: Array<string>,

    /**
     * True if approximate interpretation was enabled for this run. Edges
     * discovered with the help of approximate interpretation are not
     * distinguished individually — they are ordinary constraints by the time
     * the solver reaches its fixpoint — but this flag records that the run
     * was performed with approximation enabled.
     */
    approx?: boolean,

    /**
     * Array of files (relative to basedir).
     * The position in the array defines the file index.
     * Built in the same order as the call graph JSON `files`.
     */
    files: Array<string>,

    /**
     * Indices and source locations of functions and modules.
     * Built in the same order as the call graph JSON `functions`, so indices
     * are comparable between the two artifacts from the same run.
     */
    functions: {
        [index: number]: LocationJSON;
    },

    /**
     * Constraint variables. The position in the array defines the variable index.
     */
    variables: Array<DataFlowVariable>,

    /**
     * Tokens (abstract values). The position in the array defines the token index.
     */
    tokens: Array<DataFlowToken>,

    /**
     * Subset constraints (v1 ⊆ v2) as [from, to] variable index pairs:
     * everything that may flow into `from` may also flow into `to`.
     */
    subset: Array<[number, number]>,

    /**
     * Points-to solution (t ∈ v) as [variable index, token indices]:
     * the tokens that may flow into the variable.
     */
    pointsTo: Array<[number, Array<number>]>,

    /**
     * Variables that have been merged into a representative during solving,
     * as [variable index, representative variable index]. Both are present in
     * `variables`; only representatives carry `pointsTo` entries.
     */
    redirections: Array<[number, number]>,
};
