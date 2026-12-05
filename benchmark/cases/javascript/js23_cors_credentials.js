const express = require("express");
const cors = require("cors");
const app = express();

app.use(cors({ origin: true, credentials: true })); // EXPECT: CWE-942
