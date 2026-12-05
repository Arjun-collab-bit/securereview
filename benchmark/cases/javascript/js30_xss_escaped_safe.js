const express = require("express");
const escapeHtml = require("escape-html");
const app = express();

app.get("/search", (req, res) => {
  const term = escapeHtml(req.query.q);
  res.send(`<h1>Results for ${term}</h1>`);
});
