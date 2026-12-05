const express = require("express");
const crypto = require("crypto");
const app = express();

app.post("/login", (req, res) => {
  res.cookie("session", crypto.randomUUID()); // EXPECT: CWE-614
  res.json({ ok: true });
});
