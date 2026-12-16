import _ from 'lodash';

self.onmessage = (event) => {
  self.postMessage({ html: _.template(event.data.tpl)({}) });
};
