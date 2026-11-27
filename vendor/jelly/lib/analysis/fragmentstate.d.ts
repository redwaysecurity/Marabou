import { ConstraintVar, ObjectPropertyVarObj, ReadResultVar } from "./constraintvars";
import { ArrayToken, FunctionToken, PackageObjectToken, Token } from "./tokens";
import { DummyModuleInfo, FunctionInfo, ModuleInfo } from "./infos";
import { CallExpression, Function, Identifier, JSXIdentifier, NewExpression, Node, OptionalCallExpression, SourceLocation } from "@babel/types";
import { AccessPath, CallResultAccessPath, ComponentAccessPath, ModuleAccessPath, PropertyAccessPath } from "./accesspaths";
import { NodePath } from "@babel/traverse";
import { GlobalState } from "./globalstate";
import { ConstraintVarProducer } from "./constraintvarproducer";
import Solver from "./solver";
import { MaybeEmptyPropertyRead } from "../patching/patchdynamics";
import { ArrayMapMap, ArrayMapSet } from "../misc/arraymap";
export type ListenerID = bigint;
export type RepresentativeVar = ConstraintVar & {
    readonly __repr: unique symbol;
};
type RVT = RepresentativeVar;
export type PostponedListenerCall = [
    (t: Token) => void,
    Token
] | [
    (prop: string) => void,
    string
];
export declare class FragmentState {
    readonly a: GlobalState;
    readonly varProducer: ConstraintVarProducer;
    private readonly tokens;
    readonly vars: Set<RVT>;
    readonly redirections: Map<ConstraintVar, ConstraintVar>;
    numberOfTokens: number;
    numberOfSubsetEdges: number;
    readonly subsetEdges: ArrayMapSet<ConstraintVar, RVT, RVT>;
    readonly reverseSubsetEdges: ArrayMapSet<ConstraintVar, RVT, RVT>;
    readonly arrayEntries: ArrayMapSet<Token, ArrayToken, string>;
    readonly objectProperties: ArrayMapSet<Token, ObjectPropertyVarObj, string>;
    readonly tokenListeners: ArrayMapMap<ConstraintVar, RVT, ListenerID, (t: Token) => void>;
    readonly tokenListeners2: ArrayMapMap<ConstraintVar, RVT, ListenerID, (t: Token) => void>;
    readonly listenersProcessed: Map<ListenerID, Set<Token>>;
    readonly externalCallbacksProcessed: Set<FunctionToken>;
    readonly arrayEntriesListeners: ArrayMapMap<Token, ArrayToken, ListenerID, (prop: string) => void>;
    readonly objectPropertiesListeners: ArrayMapMap<Token, ObjectPropertyVarObj, ListenerID, (prop: string) => void>;
    readonly postponedListenerCalls: Array<PostponedListenerCall>;
    readonly postponedListenerCalls2: Array<PostponedListenerCall>;
    readonly nodesWithNewEdges: Set<ConstraintVar>;
    prevNumEdges: number;
    readonly requireGraph: Map<FunctionInfo | ModuleInfo, Set<ModuleInfo>>;
    readonly functionToFunction: Map<FunctionInfo | ModuleInfo, Set<FunctionInfo>>;
    readonly callToFunction: Map<Node, Set<FunctionInfo>>;
    readonly callToFunctionOrModule: Map<Node, Set<FunctionInfo | ModuleInfo | DummyModuleInfo>>;
    readonly callToContainingFunction: Map<Node, ModuleInfo | FunctionInfo>;
    readonly callToCalleeVars: Map<Node, Set<ConstraintVar>>;
    readonly callToModule: Map<Node, Set<ModuleInfo | DummyModuleInfo>>;
    numberOfFunctionToFunctionEdges: number;
    numberOfCallToFunctionEdges: number;
    readonly functionsWithArguments: Set<Function>;
    readonly artificialFunctions: Array<[ModuleInfo, SourceLocation]>;
    readonly callLocations: Set<Node>;
    readonly nativeCallLocations: Set<Node>;
    readonly externalCallLocations: Set<Node>;
    readonly callsWithUnusedResult: Set<Node>;
    readonly callsWithResultMaybeUsedAsPromise: Set<Node>;
    readonly functionParameters: Map<Function, Set<ConstraintVar>>;
    readonly invokedExpressions: Set<Node>;
    readonly maybeEscaping: Set<ConstraintVar>;
    readonly maybeEscapingToExternal: Map<ConstraintVar, Map<Node, FunctionInfo | ModuleInfo>>;
    readonly unhandledDynamicPropertyWrites: Map<Node, {
        src: ConstraintVar;
        source: string | undefined;
    }>;
    readonly unhandledDynamicPropertyReads: Set<Node>;
    errors: Map<Node | undefined, string | Set<string>>;
    warnings: Map<Node | undefined, string | Set<string>>;
    warningsUnsupported: Map<Node, string | Set<string>>;
    readonly moduleAccessPaths: Map<ModuleAccessPath, Map<Node, FunctionInfo | ModuleInfo>>;
    readonly propertyReadAccessPaths: Map<AccessPath, Map<string, Map<Node, {
        bp: PropertyAccessPath;
        sub: ConstraintVar;
        encl: FunctionInfo | ModuleInfo;
    }>>>;
    readonly propertyWriteAccessPaths: Map<AccessPath, Map<string, Map<Node, {
        bp: PropertyAccessPath;
        sub: ConstraintVar;
        encl: FunctionInfo | ModuleInfo;
    }>>>;
    readonly callResultAccessPaths: Map<AccessPath, Map<Node, {
        bp: CallResultAccessPath;
        sub: ConstraintVar;
        encl: FunctionInfo | ModuleInfo;
    }>>;
    readonly componentAccessPaths: Map<AccessPath, Map<Node, {
        bp: ComponentAccessPath;
        sub: ConstraintVar;
        encl: FunctionInfo | ModuleInfo;
    }>>;
    readonly importDeclRefs: Map<Identifier, Array<Identifier | JSXIdentifier>>;
    propertyReads: Array<{
        base: ConstraintVar;
        prop: string;
        node: Node;
        encl: FunctionInfo | ModuleInfo;
    }>;
    maybeEmptyPropertyReads: Array<MaybeEmptyPropertyRead>;
    dynamicPropertyWrites: Set<ConstraintVar>;
    readonly maybeEmptyMethodCalls: Map<Node, {
        baseVar: ConstraintVar;
        prop: string;
        calleeVar: ConstraintVar;
        argVars: Array<ConstraintVar | undefined>;
        caller: ModuleInfo | FunctionInfo;
    }>;
    readonly functionTokens: Set<FunctionToken>;
    readonly processedReadResultVars: Set<ReadResultVar>;
    constructor(s: Solver);
    registerCallEdge(call: Node, from: FunctionInfo | ModuleInfo, to: FunctionInfo, { native, accessor, external }?: {
        native?: boolean;
        accessor?: boolean;
        external?: boolean;
    }): void;
    registerCall(n: Node, enclosing: FunctionInfo | ModuleInfo, calleeVar: ConstraintVar | undefined, { native, external, accessor }?: {
        native?: boolean;
        external?: boolean;
        accessor?: boolean;
    }): void;
    registerMethodCall(node: Node, baseVar: ConstraintVar | undefined, prop: string | undefined, calleeVar: ConstraintVar | undefined, argVars: Array<ConstraintVar | undefined>, caller: ModuleInfo | FunctionInfo): void;
    registerRequireCall(node: Node, from: ModuleInfo | FunctionInfo, m: ModuleInfo | DummyModuleInfo): void;
    registerRequireEdge(from: FunctionInfo | ModuleInfo, to: ModuleInfo): void;
    registerCallWithUnusedResult(n: CallExpression | OptionalCallExpression | NewExpression): void;
    registerCallWithResultMaybeUsedAsPromise(n: CallExpression | OptionalCallExpression | NewExpression): void;
    registerFunctionParameter(v: ConstraintVar, fun: Function): void;
    registerEscaping(v: ConstraintVar | undefined): void;
    registerEscapingToExternal(v: ConstraintVar | undefined, n: Node, encl: FunctionInfo | ModuleInfo): void;
    registerInvokedExpression(n: Node): void;
    registerArtificialFunction(m: ModuleInfo, sl: Node["loc"]): void;
    registerUnhandledDynamicPropertyWrite(node: Node, src: ConstraintVar, source: string | undefined): void;
    registerUnhandledDynamicPropertyRead(node: Node): void;
    registerPropertyRead(typ: "read" | "call", result: ConstraintVar | undefined, base: ConstraintVar | undefined, pck: PackageObjectToken | undefined, prop: string | undefined, node: Node, encl: FunctionInfo | ModuleInfo): void;
    registerDynamicPropertyWrite(base: ConstraintVar | undefined): void;
    private makeMsg;
    error(msg: string, node?: Node): void;
    warn(msg: string, node?: Node): void;
    warnUnsupported(node: Node, msg?: string): void;
    reportUnhandledDynamicPropertyWrites(): void;
    reportUnhandledDynamicPropertyReads(): void;
    registerArguments(path: NodePath): Function | undefined;
    getRepresentative(v: ConstraintVar): RVT;
    isRepresentative(v: ConstraintVar): v is RVT;
    getTokens(v: RVT | undefined): Iterable<Token>;
    private static emptyTokensSize;
    getTokensSize(v: RVT | undefined): [number, Iterable<Token>];
    getAllVarsAndTokens(): Iterable<[RVT, Set<Token> | Array<Token>, number]>;
    private static emptySizeAndHas;
    getSizeAndHas(v: RVT | undefined): [number, (t: Token) => boolean];
    isEmpty(v: RVT): boolean;
    getNumberOfVarsWithTokens(): number;
    getLargestTokenSetSize(): number;
    getLargestSubsetEdgeOutDegree(): number;
    deleteVar(v: RVT): void;
    hasToken(v: RVT, t: Token): boolean;
    addToken(t: Token, v: RVT): boolean;
    addTokens(ts: Iterable<Token>, v: RVT): Array<Token>;
    loadModule(mode: "commonjs" | "module", str: string, path: NodePath, moduleInfo: ModuleInfo): ModuleInfo | DummyModuleInfo | undefined;
}
export {};
