const express = require("express");
const backup = require("./backup");
const app = express();
app.use(express.json());

app.post("/backup", (req, res) => {
  backup.createArchive(req.body.name);
  res.status(202).end();
});
