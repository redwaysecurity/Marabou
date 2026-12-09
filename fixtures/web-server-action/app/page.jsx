import { renderGreeting } from './actions.js';

// The form posts to a Server Action: the framework invokes `renderGreeting` with
// the submitted FormData. No JavaScript in the app ever calls it.
export default function Page() {
  return (
    <main>
      <form action={renderGreeting}>
        <input name="greeting" defaultValue="Hello <%= who %>" />
        <button type="submit">Preview</button>
      </form>
    </main>
  );
}
