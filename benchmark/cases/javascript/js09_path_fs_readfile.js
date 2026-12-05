const express = require("express");
const fs = require("fs");
const path = require("path");
const app = express();

app.get("/logs", (req, res) => {
  const file = path.join("/var/log/app", req.query.file);
  fs.readFile(file, "utf8", (err, data) => res.send(data)); // EXPECT: CWE-22
});
