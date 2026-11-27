import { FragmentState } from "../analysis/fragmentstate";
import { DataFlowGraph } from "../typings/dataflow";
export declare const DATAFLOW_JSON_VERSION = 2;
export declare function serializeDataFlow(f: FragmentState, entries?: Array<string>): DataFlowGraph;
export declare function saveDataFlow(f: FragmentState, path: string, entries?: Array<string>): void;
