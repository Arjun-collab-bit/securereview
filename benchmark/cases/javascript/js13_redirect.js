const express = require("express");
const app = express();

app.get("/login/callback", (req, res) => {
  const returnTo = req.query.returnTo || "/";
  res.redirect(returnTo); // EXPECT: CWE-601
});
