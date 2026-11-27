export type Node = {
    edges: Array<Edge>;
};
export type Edge = {
    from?: Node;
    to: Node;
    weight: number;
};
export type Graph = {
    nodes: Array<Node>;
};
export type Path = {
    totalCost: number;
    edges: Array<Readonly<Required<Edge>>>;
};
export declare function yen(g: Graph, source: Node, target: Node, K: number): Array<Path>;
