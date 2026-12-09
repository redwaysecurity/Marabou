// A CSS build step: compiles the stylesheet with postcss at build time.
import postcss from 'postcss';

const css = process.argv[2] ?? 'a { color: red }';
postcss([]).process(css).then((r) => console.log(r.css));
