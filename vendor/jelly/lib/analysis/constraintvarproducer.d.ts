import { Expression, Function, Identifier, JSXIdentifier, JSXMemberExpression, JSXNamespacedName, Node } from "@babel/types";
import { NodePath } from "@babel/traverse";
import { AccessorType, AncestorsVar, ArgumentsVar, ConstraintVar, FunctionReturnVar, IntermediateVar, NodeVar, ObjectPropertyVar, ObjectPropertyVarObj, ReadResultVar, ThisVar } from "./constraintvars";
import { ArrayToken } from "./tokens";
import { GlobalState } from "./globalstate";
import Solver from "./solver";
import { ModuleInfo } from "./infos";
export declare class ConstraintVarProducer {
    private readonly s;
    private readonly a;
    constructor(s: Solver, a: GlobalState);
    expVar(exp: Expression | JSXIdentifier | JSXMemberExpression | JSXNamespacedName, path: NodePath): ConstraintVar | undefined;
    expVar2(exp: Expression | JSXIdentifier | JSXMemberExpression | JSXNamespacedName, path: NodePath): {
        v: ConstraintVar | undefined;
        unbound?: boolean;
    };
    identVar(id: Identifier | JSXIdentifier, path: NodePath): ConstraintVar;
    identVar2(id: Identifier | JSXIdentifier, path: NodePath): {
        v: ConstraintVar;
        unbound?: boolean;
    };
    objPropVar(obj: ObjectPropertyVarObj, prop: string, accessor?: AccessorType): ObjectPropertyVar;
    arrayUnknownVar(arr: ArrayToken): ObjectPropertyVar;
    arrayAllVar(arr: ArrayToken): ObjectPropertyVar;
    returnVar(fun: Function): FunctionReturnVar;
    thisVar(fun: Function): ThisVar;
    argumentsVar(fun: Function | ModuleInfo): ArgumentsVar;
    intermediateVar(n: Node, label: string): IntermediateVar;
    nodeVar(n: Node): NodeVar;
    ancestorsVar(t: ObjectPropertyVarObj): AncestorsVar;
    readResultVar(t: ObjectPropertyVarObj, prop: string): ReadResultVar;
}
