const axios = require("axios");

const mailApiKey = "mk_7Qx2LpR9vT4bZ8nW3cY6hJ1d"; // EXPECT: CWE-798

function sendMail(to, subject) {
  return axios.post("https://mail.example.org/v1/send", { to, subject }, { headers: { "X-Api-Key": mailApiKey } });
}

module.exports = { sendMail };
