const crypto = require("crypto");

function newSessionId() {
  return crypto.randomBytes(32).toString("hex");
}

function shuffleCards(cards) {
  return cards.sort(() => Math.random() - 0.5);
}

module.exports = { newSessionId, shuffleCards };
