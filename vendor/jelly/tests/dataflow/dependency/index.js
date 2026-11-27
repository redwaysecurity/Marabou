// Flow that crosses the application/dependency boundary.
const vuln = require("vulnlib");

function makeSource() { return {tainted: 1}; }

const payload = makeSource();

vuln.render(payload);
