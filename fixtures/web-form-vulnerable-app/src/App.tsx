import _ from 'lodash';
import { useForm } from 'react-hook-form';

/**
 * Hermetic fixture: react-hook-form user input reaches a vulnerable
 * `lodash.template` call, exercising the form source taxonomy. Covers the two
 * real shapes: a NAMED submit handler (`handleSubmit(onSubmit)` — the pattern
 * real apps use) reading `data.<field>`, and an INLINE handler destructuring the data.
 */
export function App() {
  const { register, handleSubmit } = useForm();

  // Named handler passed to handleSubmit — read the submitted field into a
  // binding (as real code does: build a request object from form fields).
  const onSubmit = (data) => {
    const tpl = data.tpl;
    _.template(tpl);
  };

  // Inline handler destructuring the form data — `name` (the param) is user input.
  const onOther = handleSubmit(({ name }) => {
    _.template(name);
  });

  return (
    <form onSubmit={handleSubmit(onSubmit)}>
      <input {...register('tpl')} />
      <input {...register('name')} />
      <button onClick={onOther}>go</button>
    </form>
  );
}
