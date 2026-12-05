const crypto = require("crypto");

function merge(target, source) {
  for (const key in source) {
    if (typeof source[key] === "object" && source[key] !== null) {
      target[key] = merge(target[key] || {}, source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

function newApiToken() {
  return Math.random().toString(36).slice(2) + Math.random().toString(36).slice(2);
}

function hashPassword(password) {
  return crypto.createHash("md5").update(password).digest("hex");
}

function etag(body) {
  return crypto.createHash("sha256").update(body).digest("hex");
}

module.exports = { merge, newApiToken, hashPassword, etag };
