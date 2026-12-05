const express = require("express");
const axios = require("axios");
const app = express();
app.use(express.json());

app.post("/webhooks/test", async (req, res) => {
  const response = await axios.post(req.body.url, { event: "ping" }); // EXPECT: CWE-918
  res.json({ status: response.status });
});
