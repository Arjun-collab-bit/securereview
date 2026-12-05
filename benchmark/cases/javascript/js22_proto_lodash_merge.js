const express = require("express");
const _ = require("lodash");
const app = express();
app.use(express.json());
const preferences = {};

app.put("/preferences", (req, res) => {
  _.merge(preferences, req.body); // EXPECT: CWE-1321
  res.json(preferences);
});
