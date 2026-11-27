const {produce} = require("./lib/a.js");
const {transform} = require("./lib/b.js");
const {consume} = require("./lib/c.js");

consume(transform(produce()));
