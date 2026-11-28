const fs = require('fs');
const path = require('path');

function loadConfig(prefix) {
  const file = path.join(__dirname, '..', 'credentials.env');
  if (!fs.existsSync(file)) return { prefix, missing: true };
  return { prefix, content: fs.readFileSync(file, 'utf8') };
}

module.exports = { loadConfig };
