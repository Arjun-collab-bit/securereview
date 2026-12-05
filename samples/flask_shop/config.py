"""Application configuration for the shop back end."""

import os

DEBUG = True
SECRET_KEY = "f3b9c1d27e8a4d6b9e0c5a7f2d1b8e46"
DATABASE_URL = "postgresql://shop_admin:Rk82pLq7wVz@db.internal.example:5432/shop"
INVOICE_DIR = "/var/shop/invoices"
UPLOAD_DIR = os.environ.get("UPLOAD_DIR", "/var/shop/uploads")
SUPPORT_EMAIL = "support@shop.example"
