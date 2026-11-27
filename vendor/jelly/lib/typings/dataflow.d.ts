import { LocationJSON } from "../misc/util";
export type DataFlowVariableKind = "NodeVar" | "ObjectPropertyVar" | "FunctionReturnVar" | "ThisVar" | "ArgumentsVar" | "IntermediateVar" | "AncestorsVar" | "ReadResultVar";
export type DataFlowTokenKind = "FunctionToken" | "AllocationSiteToken" | "NativeObjectToken" | "PackageObjectToken" | "AccessPathToken";
export type DataFlowVariable = {
    kind: DataFlowVariableKind;
    loc?: LocationJSON;
    nodeType?: string;
    function?: number;
    file?: number;
    prop?: string;
    accessor?: "get" | "set";
    base?: number;
    label?: string;
    name?: string;
    repr: string;
};
export type DataFlowToken = {
    kind: DataFlowTokenKind;
    objectKind?: string;
    loc?: LocationJSON;
    function?: number;
    file?: number;
    name?: string;
    package?: string;
    accessPath?: string;
    accessPathKind?: string;
    repr: string;
};
export type DataFlowGraph = {
    version: number;
    basedir: string;
    time?: string;
    entries?: Array<string>;
    ignoreDependencies?: boolean;
    includePackages?: Array<string>;
    excludePackages?: Array<string>;
    approx?: boolean;
    files: Array<string>;
    functions: {
        [index: number]: LocationJSON;
    };
    variables: Array<DataFlowVariable>;
    tokens: Array<DataFlowToken>;
    subset: Array<[number, number]>;
    pointsTo: Array<[number, Array<number>]>;
    redirections: Array<[number, number]>;
};
