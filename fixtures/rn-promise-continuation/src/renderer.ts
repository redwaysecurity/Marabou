import { template } from 'lodash';

/** Compiles AND invokes, so `<% … %>` in the source executes here. */
export function renderTemplate(source: string): string {
  const compiled = template(source);
  return compiled({});
}
