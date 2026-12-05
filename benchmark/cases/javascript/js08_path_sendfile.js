const express = require("express");
const app = express();

app.get("/docs/:name", (req, res) => {
  res.sendFile("/srv/docs/" + req.params.name); // EXPECT: CWE-22
});
