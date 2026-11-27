import _ from 'lodash';
import { Tabs } from './tabs';

/**
 * The mis-attribution this fixture exists to prevent.
 *
 * `onValueChange` is React Native's `Switch` prop AND the prop name every Radix
 * primitive uses. React Native's model for it carries no element constraint, so
 * on a project with no React Native at all it used to match this JSX anyway —
 * producing a call edge whose stated justification cites reactnative.dev for a
 * component that is not React Native's.
 *
 * Radix's own model declines correctly here (it is pinned to `importedFrom`, and
 * `Tabs` is a local wrapper, not a Radix import), so nothing legitimate replaces
 * it. That is the deliberate trade: the edge may well be real, but Marabou can
 * only assert what it can cite.
 *
 * Measured on `formbricks/apps/web`: 59 edges attributed to React Native on an
 * app with zero React Native, 58 of them exactly this shape.
 */
function handleValue(text: string) {
  _.template(text);
}

export default function App() {
  return <Tabs value="a" onValueChange={handleValue} />;
}
