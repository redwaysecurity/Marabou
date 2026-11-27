import { ConstraintVar } from "../analysis/constraintvars";
import { Token } from "../analysis/tokens";
import { FunctionInfo } from "../analysis/infos";
import { Location } from "../misc/util";
export declare function funcToStringWithCode(info: FunctionInfo): string;
export declare function getTokenLocation(token: Token): Location | undefined;
export declare function constraintVarToStringWithCode(v: ConstraintVar): string;
