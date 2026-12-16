import _ from 'lodash';

export function render(tpl) {
  return _.template(tpl)({});
}
