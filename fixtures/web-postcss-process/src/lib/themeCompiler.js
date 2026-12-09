import postcss from 'postcss';

// The CSS enters at `process` (the bundled spec's `<postcss>().process`); the
// bare `postcss([])` call takes only the plugin list.
export function compileTheme(userCss) {
  return postcss([]).process(userCss, { from: undefined }).css;
}
