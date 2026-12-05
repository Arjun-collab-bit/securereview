const express = require("express");
const app = express();
app.use(express.text());

app.post("/rules/import", (req, res) => {
  const rules = JSON.parse(req.body);
  res.json({ count: rules.length });
});
