import { ModuleInfo } from "./infos";
import { ObjectToken } from "./tokens";
import Solver from "./solver";
export declare function findEscapingObjects(ms: ModuleInfo | Array<ModuleInfo>, solver: Solver): Set<ObjectToken>;
