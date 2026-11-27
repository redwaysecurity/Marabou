// Fork-fix regressions (see jelly.test.ts).
class Box {
    #secret() { return 1; }         // a private method has a static name (#secret)
    open() { return this.#secret(); }
}
new Box().open();
require("lodash/does-not-exist");   // deep import of an INCLUDED package that fails to resolve
