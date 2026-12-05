const express = require("express");
const app = express();
app.use(express.json());

app.post("/rules/evaluate", (req, res) => {
  const condition = req.body.condition;
  const passed = eval(condition); // EXPECT: CWE-95
  res.json({ passed });
});
