import _ from 'lodash';
export async function load() {
  const notes = await fetch('/api/notes').then((r) => r.json());
  const list = document.querySelector('#list');
  for (const note of notes) {
    const li = document.createElement('li');
    li.innerHTML = note.text;
    list.appendChild(li);
  }
  notes.forEach((n) => _.template(n.text)({}));
}
load();
