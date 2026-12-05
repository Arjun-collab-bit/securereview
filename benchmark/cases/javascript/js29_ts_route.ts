import express, { Request, Response } from "express";
import { db } from "./db";

const router = express.Router();

router.get("/invoices", async (req: Request, res: Response) => {
  const customer: string = String(req.query.customer);
  const rows = await db.query(`SELECT * FROM invoices WHERE customer = '${customer}'`); // EXPECT: CWE-89
  res.json(rows);
});

export default router;
