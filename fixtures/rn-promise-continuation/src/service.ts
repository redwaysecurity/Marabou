import { renderTemplate } from './renderer';

/**
 * The sink is never called by name here: `renderTemplate` is handed to `.then`
 * as a callback and invoked later on the microtask queue.
 *
 * Jelly models `Promise.resolve(v)` for a NON-promise `v` by injecting v's
 * TOKENS into the promise's `%PROMISE_FULFILLED_VALUES` — correct points-to, but
 * no subset edge, so a walk over the value-flow edges stops dead at `source`.
 * The engine's promise bridge restores that one edge; everything downstream
 * (fulfilled-values → the callback's parameter, across the file boundary) is
 * already wired by Jelly.
 */
export function renderMessage(source: string): Promise<string> {
  return Promise.resolve(source).then(renderTemplate);
}
