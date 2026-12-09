import _ from 'lodash';
fetch('/api/notes')
  .then((res) => res.json())
  .then((data) => {
    document.querySelector('#out').innerHTML = data.html;
    _.template(data.tpl)({});
  });
