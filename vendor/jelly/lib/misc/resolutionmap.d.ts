export type ResolutionMap = {
    imports?: Record<string, Record<string, Array<string>>>;
    sites?: Record<string, Record<string, Array<string>>>;
};
export declare function getResolutionMap(): ResolutionMap | undefined;
