import _ from 'lodash';

// The workspace library owns the vulnerable call.
export function renderTemplate(source, model) {
  return _.template(source)(model);
}
