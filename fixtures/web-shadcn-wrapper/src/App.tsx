import _ from 'lodash';
import { Tabs, DeadEndTabs, OverriddenTabs } from './tabs';

function handleValue(text: string) {
  _.template(text);
}

function deadEnd(text: string) {
  _.template(text);
}

function overridden(text: string) {
  _.template(text);
}

export default function App() {
  return (
    <>
      {/* Provable: the prop rides the rest spread into Radix's Root. */}
      <Tabs value="a" onValueChange={handleValue} />
      {/* Not provable: destructured out and dropped. */}
      <DeadEndTabs value="b" onValueChange={deadEnd} />
      {/* Not provable: an explicit attribute after the spread wins. */}
      <OverriddenTabs value="c" onValueChange={overridden} />
    </>
  );
}
