import { LoadFnOutput, LoadHookContext, ResolveFnOutput, ResolveHookContext } from "module";
import { options } from "../options";
import { MessagePort } from "worker_threads";
export declare function initialize({ opts, port2: p2 }: {
    opts: Partial<typeof options>;
    port2: MessagePort;
}): Promise<void>;
export declare function resolve(specifier: string, context: ResolveHookContext, nextResolve: (specifier: string, context?: ResolveHookContext) => ResolveFnOutput | Promise<ResolveFnOutput>): Promise<ResolveFnOutput>;
export declare function load(url: string, context: LoadHookContext, nextLoad: (url: string, context: LoadHookContext) => Promise<LoadFnOutput>): Promise<LoadFnOutput>;
