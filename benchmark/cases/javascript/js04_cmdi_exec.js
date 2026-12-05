const express = require("express");
const { exec } = require("child_process");
const app = express();

app.post("/thumbnail", (req, res) => {
  const file = req.body.file;
  exec(`convert uploads/${file} -resize 128x128 thumbs/${file}`, (err) => { // EXPECT: CWE-78
    res.json({ ok: !err });
  });
});
