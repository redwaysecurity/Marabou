// An app-only value is stored and read back: nothing a user controls flows through the key.
localStorage.setItem('theme', 'dark');

export function apply() {
  document.querySelector('#out').innerHTML = localStorage.getItem('theme');
}

apply();
