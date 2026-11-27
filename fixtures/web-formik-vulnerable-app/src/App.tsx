import _ from 'lodash';
import { Formik, useFormik } from 'formik';

/**
 * Hermetic fixture: Formik form values reach a vulnerable `lodash.template`
 * call. Covers both entry points — the <Formik onSubmit={…}> element and the
 * useFormik({ onSubmit }) hook config. `onSubmit(values)` delivers user input.
 */
function ViaHook() {
  useFormik({
    initialValues: { name: '' },
    onSubmit: (values) => {
      const n = values.name;
      _.template(n);
    },
  });
  return <form />;
}

export function App() {
  return (
    <div>
      <Formik
        initialValues={{ tpl: '' }}
        onSubmit={(values) => {
          const tpl = values.tpl;
          _.template(tpl);
        }}
      >
        {() => <form />}
      </Formik>
      <ViaHook />
    </div>
  );
}
