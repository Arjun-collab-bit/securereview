const express = require("express");
const app = express();

app.get("/avatar", async (req, res) => {
  const imageUrl = req.query.src;
  const upstream = await fetch(imageUrl); // EXPECT: CWE-918
  res.type(upstream.headers.get("content-type")).send(Buffer.from(await upstream.arrayBuffer()));
});
