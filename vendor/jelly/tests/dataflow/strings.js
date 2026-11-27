// The same chain with a PRIMITIVE (string) value. Jelly holds no token for a
// string, so these constraint variables have empty points-to sets — they must
// still appear as nodes with their subset edges intact.
function sink(v) { return v; }

const a = "literal";
const b = a;

sink(b);
