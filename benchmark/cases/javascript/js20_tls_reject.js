const https = require("https");

const agent = new https.Agent({ rejectUnauthorized: false }); // EXPECT: CWE-295

function getStatus(callback) {
  https.get("https://status.internal.example/health", { agent }, callback);
}

module.exports = { getStatus };
