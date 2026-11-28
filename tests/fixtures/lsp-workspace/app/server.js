// Request handling for the editor fixture.
const { loadConfig } = require('./lib/handler');

function start(port) {
  const config = loadConfig('AKIA');
  return { port, config };
}

module.exports = { start };
