import _ from 'lodash';
export async function load() {
  const res = await fetch('/api/page');
  document.querySelector('#out').innerHTML = await res.text();
  _.template(await res.text())({});
}
load();
