const crypto = require("crypto");

function hashPassword(password, salt) {
  return crypto.createHash("sha1").update(salt + password).digest("hex"); // EXPECT: CWE-328
}

module.exports = { hashPassword };
