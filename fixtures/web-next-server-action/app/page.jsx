import { importConfig } from './actions.ts';
export default function Page() {
  return (
    <form action={importConfig}>
      <textarea name="config" />
      <button type="submit">import</button>
    </form>
  );
}
