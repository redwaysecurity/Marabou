import _ from 'lodash';
const xhr = new XMLHttpRequest();
xhr.open('GET', '/api/page');
xhr.onload = () => {
  document.querySelector('#out').innerHTML = xhr.responseText;
  _.template(xhr.responseText)({});
};
xhr.send();
