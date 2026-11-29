import mysql from "mysql2/promise";
import "dotenv/config";
import fs from "node:fs";

const isLocal = ["localhost", "127.0.0.1"].includes(
  process.env.DB_HOST || "localhost"
);

const db = mysql.createPool({
  host: process.env.DB_HOST || "localhost",
  port: Number(process.env.DB_PORT || 3306),
  user: process.env.DB_USER || "root",
  password: process.env.DB_PASSWORD || "",
  database: process.env.DB_NAME || "holland_restaurant",

  ...(!isLocal && {
    ssl: {
      ca: fs.readFileSync(new URL("../ca.pem", import.meta.url), "utf8"),
      rejectUnauthorized: true,
    },
  }),

  waitForConnections: true,
  connectionLimit: 10,
});

export default db;
