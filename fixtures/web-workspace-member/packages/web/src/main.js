import { renderTemplate } from '@acme/render-lib';

// A workspace member analysed as the project: the sibling library is the app's
// own code, linked from the workspace root, never named with --app-packages.
window.addEventListener('message', (event) => {
  document.querySelector('#out').textContent = renderTemplate(event.data, { name: 'reader' });
});
