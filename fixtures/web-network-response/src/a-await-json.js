import _ from 'lodash';
export async function load() {
  const res = await fetch('/api/notes');
  const data = await res.json();
  document.querySelector('#out').innerHTML = data.html;
  return _.template(data.tpl)({});
}
load();
