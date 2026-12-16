// A deep import of the library's ESM build. The workspace is NOT built: dist/
// does not exist, the code is packages/lib/src/render.js.
import { render } from '@ws/lib/dist/esm/render';

window.addEventListener('message', (event) => {
  document.querySelector('#out').textContent = render(event.data);
});
