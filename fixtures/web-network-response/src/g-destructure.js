import _ from 'lodash';
export async function load() {
  const { html, tpl } = await (await fetch('/api/page')).json();
  document.querySelector('#out').innerHTML = html;
  _.template(tpl)({});
}
load();
