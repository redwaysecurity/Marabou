import _ from 'lodash';
// NEGATIVE: a local constant is rendered; the fetched body goes nowhere near the sinks.
export async function load() {
  const res = await fetch('/api/page');
  const ignored = await res.json();
  console.log(ignored.count);
  const fixed = '<b>static</b>';
  document.querySelector('#out').innerHTML = fixed;
  _.template('hello <%= name %>')({ name: 'x' });
}
load();
