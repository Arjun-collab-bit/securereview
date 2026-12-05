const express = require("express");
const app = express();
const ALLOWED = new Set(["/dashboard", "/settings", "/billing"]);

app.get("/continue", (req, res) => {
  const target = ALLOWED.has(req.query.to) ? req.query.to : "/dashboard";
  res.redirect(target);
});
