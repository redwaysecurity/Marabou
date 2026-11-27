const big = 9007199254740993n;
type T = { a: string };
const x = { a: 'v' } as T;
const y = (x as T)!.a;
class C extends Object { m() { return y; } }
const el = <div id={y}>{big.toString()}</div>;
async function load() { return await import('./contamination.js'); }
export { el, load, C };
