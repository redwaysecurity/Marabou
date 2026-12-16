const _ = require('lodash');
console.log(_.template('hello <%= name %>')({ name: process.argv[2] }));
