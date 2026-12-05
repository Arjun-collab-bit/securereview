function createInviteToken() {
  let token = "";
  for (let i = 0; i < 6; i++) token += Math.floor(Math.random() * 10); // EXPECT: CWE-330
  return token;
}

module.exports = { createInviteToken };
