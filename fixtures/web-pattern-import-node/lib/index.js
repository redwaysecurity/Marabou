import _ from 'lodash';

// Outside ./panels/: reachable through `../lib` in the request.
export function render(tpl) {
  return _.template(tpl)({});
}
