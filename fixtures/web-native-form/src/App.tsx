import _ from 'lodash';

/**
 * Hermetic fixture for the NATIVE HTML form idiom (no react-hook-form/Formik) — a
 * `<form onSubmit={…}>` handler that reads the submitted values off the DOM via
 * `new FormData(e.currentTarget)` and `formData.get('field')`. This is the shape
 * real Next.js apps use (e.g. an auth form's `signInWithOAuth`). The submitted
 * value must reach the vulnerable `_.template` call and confirm.
 */
export function App() {
  const handleSubmit = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const formData = new FormData(e.currentTarget);
    const tpl = String(formData.get('tpl')).trim();
    _.template(tpl);
  };
  return (
    <form onSubmit={handleSubmit}>
      <input name="tpl" />
      <button type="submit">go</button>
    </form>
  );
}
