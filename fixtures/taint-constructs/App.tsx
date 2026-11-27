import { useState } from 'react';
import * as _react from 'react';
import { TextInput } from 'react-native';

/**
 * Hermetic fixture for the taint pass-through model. A single TextInput is the
 * user-input source `q`; each case flows `q` through a builtin taint-transparent
 * construct into `sink(...)`. The E2E test targets each `sink(...)` call
 * (marked `@case:NAME`) and asserts the taint reaches it — except `@case:negative`.
 *
 * Pattern is `const c = CONSTRUCT(q)` then `sink(c)` (so the `+`/call result has
 * a consumer var to bridge into); the sink results are RETURNED in an array so
 * each `sink(...)` call has a value-flow edge (is present in the graph).
 */

// Stand-in vulnerable sink; the test provides each call site as a taint sink.
function sink(x: unknown): unknown {
  return x;
}

// A component rendered through a COMPILED createElement: its props arrive as an
// object literal handed to React, which is not analysed — nothing connects that
// object to the parameter. `var pv = _ref.pv` is babel's lowering of `({ pv })`.
function PropChild(_ref: any) {
  var pv = _ref.pv;
  return sink(pv); // @case:react-prop
}

// A local function the definition layer's call/return example passes through.
function defTrim(p: string): string {
  return p.trim();
}

export default function App() {
  const [q, setQ] = useState('');
  // COMPILED useState (babel/TS lowering): a holder plus indexed reads. The setter
  // must reach the state exactly as `const [x, setX]` does.
  var _cs = (0, _react.useState)(''),
    csVal = _cs[0],
    setCsVal = _cs[1];
  // The INITIAL value flows into the state too — ESM and compiled.
  const [initVal] = useState(q);
  var _ci = (0, _react.useState)(q),
    ciVal = _ci[0];

  const run = (): unknown[] => {
    const cConcat = 'https://api/' + q;
    const cTemplate = `https://api/${q}`;
    const cJson = JSON.parse(q);
    const cDecode = decodeURIComponent(q);
    const cString = String(q);
    const cStrConcat = q.concat('/x');
    const cEntries = Object.entries(JSON.parse(q));
    let cPlusEq = 'p=';
    cPlusEq += q;
    const cChain = ('a' + q).trim().slice(0, 5);
    const cSpread = { ...JSON.parse(q) };
    // Spread in a CALL's ARGUMENTS. Jelly does not model it (it warns
    // "SpreadElement in arguments" and gives the argument no var), so the sink
    // resolver has to descend into the spread's operand.
    const cSpreadArgs = q.split('&');
    // Um ELEMENTO contaminado num literal de array. O Jelly modela a escrita da
    // propriedade (ler `cArrElem[0]` de volta funciona), mas nada liga o
    // elemento à VARIÁVEL do array — que é o que o sink enxerga.
    const cArrElem = [q];
    const cArrSpread = [q];
    // O irmão do array, para objetos: um valor contaminado numa PROPRIEDADE. É a
    // forma que aparece em código real — um objeto de configuração montado pelo
    // chamador e entregue inteiro ao cliente HTTP.
    const cObjProp = { url: q, method: 'GET' };
    // Sem literal: o objeto é montado por ATRIBUIÇÃO. É a forma de um config
    // construído incrementalmente, e o Jelly escreve o valor num
    // ObjectPropertyVar que nenhuma aresta entre variáveis alcança.
    const cObjAssign: Record<string, unknown> = {};
    cObjAssign.url = q;
    // --- Containers, the shapes real code uses (spec cases A-F) ------------
    // A: property SHORTHAND — `{ url }`, not `{ url: q }`.
    const aUrl = q;
    const cPropShorthand = { url: aUrl };
    // B: an intermediate variable between the source and the property.
    const bUrl = q;
    const bValue = bUrl;
    const cPropIndirect = { url: bValue };
    // D: an element pushed INTO a container. The container is built up rather than
    // written out, which is how real code assembles one — and the form every
    // engine missed: the write lands in the container OBJECT, the sink reads the
    // container VARIABLE, and nothing joined the two.
    const dValues: string[] = [];
    dValues.push(q);
    // E: that container nested inside another container.
    const eValues: string[] = [];
    eValues.push(q);
    const cContainerNested = { params: eValues };
    // F: ES5 — the value crosses an intermediate function before reaching the
    // container. `es5Collect` is a plain function expression closing over a
    // container declared with `var`; the taint has to cross arg -> param, then
    // param -> captured container.
    var es5Bag = [];
    var es5Collect = function (v) {
      es5Bag.push(v);
    };
    es5Collect(q);
    // F': the same crossing, but the callee MUTATES an object it was handed.
    function es5Assign(target, v) {
      target.url = v;
    }
    var es5Cfg = {};
    es5Assign(es5Cfg, q);

    setCsVal(q);
    const cProp = _react.createElement(PropChild, { pv: q });

    // --- The DEFINITION layer's reference programs (nodes = definitions, edges =
    // transformations, in order). Each is the brief's example as written.
    const dCopy = q; // y = x: a plain copy, an `=` edge
    const dLiteral = q + 'a'; // y = x + "a": concatenation with a literal
    let dReassign = q; // let y = x; y = y + "a": two definitions, y#1 and y#2
    dReassign = dReassign + 'a';
    const dOther = 'z';
    const dTwoInputs = q + dOther; // z = x + y: two edges sharing one operation
    const dRet = defTrim(q); // call → param → return → call result
    let dBranch = q;
    if (dOther.length > 0) {
      dBranch = dBranch + 'a'; // a branch: both definitions may reach the read
    }

    const cNegative = 'https://api/constant';

    return [
      sink(cConcat), // @case:concat
      sink(cTemplate), // @case:template
      sink(cJson), // @case:json-parse
      sink(cDecode), // @case:decode
      sink(cString), // @case:string
      sink(cStrConcat), // @case:str-concat
      sink(cEntries), // @case:obj-entries
      sink(cPlusEq), // @case:plus-assign
      sink(cChain), // @case:concat-chain
      sink(cSpread), // @case:obj-spread
      // DIRECT constructs in the sink argument (no intermediate binding): the `+`
      // result has no var of its own, so the sink resolver must descend into the
      // operands. The ubiquitous URL-building sink `api.get('/x' + userInput)`.
      sink('https://api/' + q), // @case:concat-direct
      sink('https://api/' + q + '/details'), // @case:concat-direct-multi
      sink(`https://api/${q}`), // @case:template-direct
      sink(...cSpreadArgs), // @case:spread-args
      sink(cArrElem), // @case:array-element
      sink(...cArrSpread), // @case:array-element-spread
      sink(cObjProp), // @case:object-property
      sink(cObjAssign), // @case:object-property-assign
      sink(cPropShorthand), // @case:object-property-shorthand
      sink(cPropIndirect), // @case:object-property-indirect
      sink(dValues), // @case:container-push
      sink(cContainerNested), // @case:container-nested
      sink(es5Bag), // @case:es5-closure-container
      sink(es5Cfg), // @case:es5-param-mutation
      sink(csVal), // @case:react-state-compiled
      sink(initVal), // @case:react-state-init
      sink(ciVal), // @case:react-state-init-compiled
      cProp,
      sink(dCopy), // @case:def-copy
      sink(dLiteral), // @case:def-literal
      sink(dReassign), // @case:def-reassign
      sink(dTwoInputs), // @case:def-two-inputs
      sink(`${dRet}/q`), // @case:def-call-return
      sink(dBranch), // @case:def-branch
      sink(cNegative), // @case:negative
    ];
  };

  return <TextInput value={q} onChangeText={setQ} onFocus={() => run()} />;
}
