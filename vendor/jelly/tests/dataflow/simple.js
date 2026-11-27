// Parameter flow, return-value flow and call-result flow in one chain:
// source -> foo's parameter x -> foo's return -> value -> sink's parameter v
function makeSource() { return {tainted: 1}; }
function sink(v) { return v; }

const source = makeSource();

function foo(x) {
    return x;
}

const value = foo(source);

sink(value);
