import { renderInline } from './actions.js';

// The action is only ever REFERENCED (as the form's `action` prop): no call in the
// app passes it anywhere, so Jelly never invokes it and its parameter has no var.
export default function Page() {
  return (
    <main>
      <form action={renderInline}>
        <input name="greeting" defaultValue="Hello <%= who %>" />
        <button type="submit">Preview</button>
      </form>
    </main>
  );
}
