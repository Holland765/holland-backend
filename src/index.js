import express from "express";
import cors from "cors";
import db from "./db.js";
import bcrypt from "bcrypt";
import crypto from "crypto";
import { sendEmail } from "./email.js";
import orderRoutes from "./routes/orderRoutes.js";
import { seedMenu } from "./data/seedMenu.js";

const app = express();
const tokenSecret = process.env.AUTH_SECRET;
const isStrongPassword = (password) =>
  typeof password === "string" &&
  password.length >= 8 &&
  /[A-Z]/.test(password) &&
  /[a-z]/.test(password) &&
  /\d/.test(password) &&
  /[^A-Za-z0-9\s]/.test(password);
const passwordRequirementsMessage =
  "Nenosiri lazima liwe na angalau herufi 8, herufi kubwa na ndogo, namba na alama maalum";

if (!tokenSecret) {
  throw new Error("AUTH_SECRET must be set in the backend .env file");
}

const encode = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
const signToken = (payload) => {
  const body = encode({ ...payload, exp: Date.now() + 1000 * 60 * 60 * 12 });
  const signature = crypto.createHmac("sha256", tokenSecret).update(body).digest("base64url");
  return `${body}.${signature}`;
};
const verifyToken = (token) => {
  try {
    const [body, signature] = token.split(".");
    if (!body || !signature) return null;

    const expected = crypto
      .createHmac("sha256", tokenSecret)
      .update(body)
      .digest("base64url");

    const actualBuffer = Buffer.from(signature);
    const expectedBuffer = Buffer.from(expected);

    if (
      actualBuffer.length !== expectedBuffer.length ||
      !crypto.timingSafeEqual(actualBuffer, expectedBuffer)
    ) {
      return null;
    }

    const payload = JSON.parse(Buffer.from(body, "base64url").toString());
    return payload.exp > Date.now() ? payload : null;
  } catch {
    return null;
  }
};


const maskEmail = (email) => {
  const [name, domain] = email.split("@");
  return `${name.slice(0, 1)}***@${domain}`;
};

const reserveAdminOtpSend = async (userId) => {
  const connection = await db.getConnection();
  let transactionOpen = false;

  try {
    await connection.beginTransaction();
    transactionOpen = true;

    const [insertResult] = await connection.query(
      `INSERT IGNORE INTO admin_login_otp_limits
        (user_id, window_started_at, last_sent_at, send_count)
       VALUES (?, UTC_TIMESTAMP(), UTC_TIMESTAMP(), 1)`,
      [userId]
    );

    // First OTP: allow immediately.
    if (insertResult.affectedRows === 1) {
      await connection.commit();
      transactionOpen = false;
      return;
    }

    const [rows] = await connection.query(
      `SELECT send_count,
              TIMESTAMPDIFF(SECOND, window_started_at, UTC_TIMESTAMP()) AS window_age,
              TIMESTAMPDIFF(SECOND, last_sent_at, UTC_TIMESTAMP()) AS seconds_since_last
       FROM admin_login_otp_limits
       WHERE user_id = ?
       FOR UPDATE`,
      [userId]
    );

    const limit = rows[0];

    if (!limit) {
      throw new Error("OTP_LIMIT_STATE_MISSING");
    }

    if (Number(limit.window_age) >= 900) {
      await connection.query(
        `UPDATE admin_login_otp_limits
         SET window_started_at = UTC_TIMESTAMP(),
             last_sent_at = UTC_TIMESTAMP(),
             send_count = 1
         WHERE user_id = ?`,
        [userId]
      );
    } else {
      if (Number(limit.seconds_since_last) < 30) {
        throw new Error("OTP_COOLDOWN");
      }

      if (Number(limit.send_count) >= 4) {
        throw new Error("OTP_LIMIT_REACHED");
      }

      await connection.query(
        `UPDATE admin_login_otp_limits
         SET last_sent_at = UTC_TIMESTAMP(),
             send_count = send_count + 1
         WHERE user_id = ?`,
        [userId]
      );
    }

    await connection.commit();
    transactionOpen = false;
  } catch (error) {
    if (transactionOpen) await connection.rollback();
    throw error;
  } finally {
    connection.release();
  }
};

const sendAdminLoginOtp = async (user) => {
  // Enforce cooldown and send limits before generating a new code.
  await reserveAdminOtpSend(user.id);

  const challengeId = crypto.randomUUID();
  const otp = crypto.randomInt(0, 1000000).toString().padStart(6, "0");
  const otpHash = crypto
    .createHash("sha256")
    .update(`${challengeId}:${otp}`)
    .digest("hex");

  await db.query(
    "UPDATE admin_login_otps SET consumed_at = UTC_TIMESTAMP() WHERE user_id = ? AND consumed_at IS NULL",
    [user.id]
  );

  await db.query(
    `INSERT INTO admin_login_otps
      (challenge_id, user_id, otp_hash, expires_at, attempts)
     VALUES (?, ?, ?, DATE_ADD(UTC_TIMESTAMP(), INTERVAL 5 MINUTE), 0)`,
    [challengeId, user.id, otpHash]
  );

  try {
    await sendEmail({
      to: user.email,
      subject: "Holland Restaurant - Admin Login Verification",
      text: `Your Holland Restaurant verification code is ${otp}. It expires in 5 minutes.`,
      html: `
        <div style="font-family:Arial,sans-serif;max-width:520px;margin:auto;padding:28px;background:#0f172a;color:#fff;border-radius:16px">
          <h2 style="color:#60a5fa">Admin Login Verification</h2>
          <p>Hello ${String(user.full_name || "Admin").replace(/[&<>"']/g, "")},</p>
          <p>Your Holland Restaurant verification code is:</p>
          <div style="font-size:34px;font-weight:bold;letter-spacing:10px;text-align:center;padding:20px;background:#1e293b;border-radius:12px;color:#93c5fd">${otp}</div>
          <p>This code expires in <strong>5 minutes</strong>.</p>
          <p>If you did not request this code, you can ignore this email.</p>
        </div>
      `
    });

  } catch (error) {
    await db.query(
      "DELETE FROM admin_login_otps WHERE challenge_id = ?",
      [challengeId]
    );
    throw error;
  }

  return {
    challengeId,
    emailHint: maskEmail(user.email)
  };
};

const requireRole = (...roles) => async (req, res, next) => {
  const token = req.headers.authorization?.replace(/^Bearer\s+/i, "");

  try {
    const payload = token ? verifyToken(token) : null;

    if (!payload || !payload.id) {
      return res.status(401).json({
        message: "Kikao cha kuingia kimeisha au si sahihi",
      });
    }

    const [users] = await db.query(
      "SELECT id, full_name, email, role, is_owner, is_active, is_deleted FROM users WHERE id = ? LIMIT 1",
      [payload.id]
    );

    const user = users[0];

    if (!user || Number(user.is_deleted) === 1 || !roles.includes(user.role)) {
      return res.status(403).json({
        message: "Huruhusiwi kufanya kitendo hiki",
      });
    }

    if (user.role === "admin" && Number(user.is_active) !== 1) {
      return res.status(403).json({
        message: "Akaunti yako ya Admin imesimamishwa. Wasiliana na Owner Admin.",
      });
    }

    req.user = user;
    return next();
  } catch (error) {
    console.error("Authorization error:", error.message);
    return res.status(401).json({
      message: "Kikao cha kuingia kimeisha au si sahihi",
    });
  }
};

const requireOwner = (req, res, next) => {
  if (req.user?.role !== "admin" || Number(req.user?.is_owner) !== 1) {
    return res.status(403).json({
      message: "Kitendo hiki kinaruhusiwa kwa Owner Admin pekee",
    });
  }

  return next();
};


const hasColumn = async (table, column) => {
  const [rows] = await db.query(
    `SELECT 1 FROM information_schema.COLUMNS
     WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?`,
    [table, column]
  );
  return rows.length > 0;
};

const ensureSchema = async () => {
  if (!(await hasColumn("users", "phone"))) {
    await db.query("ALTER TABLE users ADD COLUMN phone VARCHAR(30) NULL AFTER email");
  }
  if (!(await hasColumn("users", "address"))) {
    await db.query("ALTER TABLE users ADD COLUMN address VARCHAR(255) NULL AFTER phone");
  }
  if (!(await hasColumn("users", "avatar"))) {
    await db.query("ALTER TABLE users ADD COLUMN avatar MEDIUMTEXT NULL AFTER address");
  }

  if (!(await hasColumn("users", "is_owner"))) {
    await db.query(
      "ALTER TABLE users ADD COLUMN is_owner TINYINT(1) NOT NULL DEFAULT 0"
    );
  }
  if (!(await hasColumn("users", "is_active"))) {
    await db.query(
      "ALTER TABLE users ADD COLUMN is_active TINYINT(1) NOT NULL DEFAULT 1"
    );
  }
  if (!(await hasColumn("users", "is_deleted"))) {
    await db.query(
      "ALTER TABLE users ADD COLUMN is_deleted TINYINT(1) NOT NULL DEFAULT 0"
    );
  }
  await db.query(`
    CREATE TABLE IF NOT EXISTS password_reset_tokens (
      token_hash CHAR(64) NOT NULL PRIMARY KEY,
      user_id BIGINT UNSIGNED NOT NULL,
      expires_at DATETIME NOT NULL,
      created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
      INDEX idx_password_reset_user (user_id),
      INDEX idx_password_reset_expiry (expires_at)
    )
  `);
  await db.query(`
    CREATE TABLE IF NOT EXISTS admin_login_otps (
      challenge_id CHAR(36) NOT NULL PRIMARY KEY,
      user_id BIGINT UNSIGNED NOT NULL,
      otp_hash CHAR(64) NOT NULL,
      expires_at DATETIME NOT NULL,
      attempts TINYINT UNSIGNED NOT NULL DEFAULT 0,
      consumed_at DATETIME NULL,
      created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
      INDEX idx_admin_otp_user (user_id),
      INDEX idx_admin_otp_expiry (expires_at)
    )
  `);
  await db.query(`
    CREATE TABLE IF NOT EXISTS admin_login_otp_limits (
      user_id BIGINT UNSIGNED NOT NULL PRIMARY KEY,
      window_started_at DATETIME NOT NULL,
      last_sent_at DATETIME NOT NULL,
      send_count TINYINT UNSIGNED NOT NULL DEFAULT 1
    )
  `);
  if (!(await hasColumn("products", "prep_time"))) {
    await db.query("ALTER TABLE products ADD COLUMN prep_time VARCHAR(50) NULL AFTER category");
  }
  if (!(await hasColumn("products", "available_until"))) {
    await db.query("ALTER TABLE products ADD COLUMN available_until DATETIME NULL AFTER available");
  }
  if (!(await hasColumn("products", "availability_message"))) {
    await db.query("ALTER TABLE products ADD COLUMN availability_message VARCHAR(255) NULL AFTER available_until");
  }
  await seedMenu();
  await db.query(`
    CREATE TABLE IF NOT EXISTS orders (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      order_code VARCHAR(32) NOT NULL UNIQUE,
      customer_id BIGINT UNSIGNED NOT NULL,
      customer_name VARCHAR(255) NOT NULL,
      customer_username VARCHAR(255) NOT NULL,
      customer_phone VARCHAR(50) NOT NULL DEFAULT '',
      customer_address VARCHAR(500) NOT NULL DEFAULT '',
      category VARCHAR(100) NOT NULL DEFAULT 'Foods',
      status VARCHAR(40) NOT NULL DEFAULT 'Pending',
      assigned_to BIGINT UNSIGNED NULL,
      payment_method VARCHAR(255) NOT NULL,
      payment_phone VARCHAR(50) NOT NULL DEFAULT '',
      payment_status VARCHAR(50) NOT NULL,
      payment_reference VARCHAR(100) NULL,
      payment_verified_by BIGINT UNSIGNED NULL,
      payment_verified_at DATETIME NULL,
      payment_rejected_by BIGINT UNSIGNED NULL,
      payment_rejected_at DATETIME NULL,
      items JSON NOT NULL,
      subtotal DECIMAL(12, 2) NOT NULL,
      fee DECIMAL(12, 2) NOT NULL,
      total DECIMAL(12, 2) NOT NULL,
      special_notes TEXT NULL,
      created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
      INDEX idx_orders_customer_created (customer_id, created_at),
      INDEX idx_orders_delivery_created (assigned_to, created_at),
      UNIQUE KEY uq_orders_payment_reference (payment_reference)
    )
  `);
  for (const [column, length] of [["payment_method", 255], ["payment_status", 50]]) {
    const [columns] = await db.query(
      `SELECT DATA_TYPE, CHARACTER_MAXIMUM_LENGTH
       FROM information_schema.COLUMNS
       WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'orders' AND COLUMN_NAME = ?`,
      [column]
    );
    const existingColumn = columns[0];

    if (
      existingColumn &&
      (existingColumn.DATA_TYPE !== "varchar" ||
        Number(existingColumn.CHARACTER_MAXIMUM_LENGTH) < length)
    ) {
      await db.query(
        `ALTER TABLE orders MODIFY COLUMN ${column} VARCHAR(${length}) NOT NULL`
      );
    }
  }
  if (!(await hasColumn("orders", "payment_reference"))) {
    await db.query("ALTER TABLE orders ADD COLUMN payment_reference VARCHAR(100) NULL");
  }
  if (!(await hasColumn("orders", "payment_verified_by"))) {
    await db.query("ALTER TABLE orders ADD COLUMN payment_verified_by BIGINT UNSIGNED NULL");
  }
  if (!(await hasColumn("orders", "payment_verified_at"))) {
    await db.query("ALTER TABLE orders ADD COLUMN payment_verified_at DATETIME NULL");
  }
  if (!(await hasColumn("orders", "payment_rejected_by"))) {
    await db.query("ALTER TABLE orders ADD COLUMN payment_rejected_by BIGINT UNSIGNED NULL");
  }
  if (!(await hasColumn("orders", "payment_rejected_at"))) {
    await db.query("ALTER TABLE orders ADD COLUMN payment_rejected_at DATETIME NULL");
  }
  const [paymentReferenceIndex] = await db.query(
    `SELECT 1 FROM information_schema.STATISTICS
     WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'orders'
       AND INDEX_NAME = 'uq_orders_payment_reference'`
  );
  if (paymentReferenceIndex.length === 0) {
    await db.query("ALTER TABLE orders ADD UNIQUE INDEX uq_orders_payment_reference (payment_reference)");
  }

};

db.getConnection()
  .then((connection) => {
    console.log("✅ MySQL connected successfully!");
    connection.release();
  })
  .catch((error) => {
    console.error("❌ MySQL connection failed:", error.message);
  });

app.use(cors());
app.use(express.json({ limit: "2mb" }));
app.use("/api/orders", orderRoutes(requireRole));

app.get("/", (req, res) => {
  res.json({
    message: "Holland Restaurant Backend is running successfully!"
  });
});

app.put("/api/profile/avatar", requireRole("customer", "admin", "delivery"), async (req, res) => {
  const { avatar } = req.body;
  const dataUrlPrefix = "data:image/jpeg;base64,";

  if (
    typeof avatar !== "string" ||
    avatar.length > 1_500_000 ||
    !avatar.startsWith(dataUrlPrefix) ||
    !/^[A-Za-z0-9+/]+={0,2}$/.test(avatar.slice(dataUrlPrefix.length))
  ) {
    return res.status(400).json({ message: "Picha ya wasifu si sahihi au ni kubwa sana" });
  }

  const imageData = Buffer.from(avatar.slice(dataUrlPrefix.length), "base64");
  if (imageData.length < 3 || imageData[0] !== 0xff || imageData[1] !== 0xd8 || imageData[2] !== 0xff) {
    return res.status(400).json({ message: "Picha ya wasifu lazima iwe JPEG halali" });
  }

  try {
    await db.query("UPDATE users SET avatar = ? WHERE id = ?", [avatar, req.user.id]);
    const [users] = await db.query("SELECT avatar FROM users WHERE id = ?", [req.user.id]);

    if (users.length === 0) {
      return res.status(404).json({ message: "Akaunti haijapatikana" });
    }

    res.json({ avatar: users[0].avatar });
  } catch (error) {
    console.error("Error saving profile avatar:", error.message);
    res.status(500).json({ message: "Imeshindikana kuhifadhi picha ya wasifu" });
  }
});


// OWNER ONLY: Create a regular Admin account
app.post("/api/admins", requireRole("admin"), requireOwner, async (req, res) => {
  try {
    const { full_name, email, password, phone = null, address = null } = req.body;

    if (
      typeof full_name !== "string" ||
      !full_name.trim() ||
      typeof email !== "string" ||
      !email.trim() ||
      typeof password !== "string" ||
      !password
    ) {
      return res.status(400).json({
        message: "Jina, email na password vinahitajika"
      });
    }

    const cleanEmail = email.trim().toLowerCase();

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
      return res.status(400).json({ message: "Email si sahihi" });
    }

    if (!isStrongPassword(password)) {
      return res.status(400).json({
        message: passwordRequirementsMessage
      });
    }

    const hashedPassword = await bcrypt.hash(password, 12);

    const [result] = await db.query(
      `INSERT INTO users
       (full_name, email, phone, address, password, role, is_owner)
       VALUES (?, ?, ?, ?, ?, 'admin', 0)`,
      [full_name.trim(), cleanEmail, phone, address, hashedPassword]
    );

    return res.status(201).json({
      message: "Admin account created successfully",
      admin: {
        id: result.insertId,
        full_name: full_name.trim(),
        email: cleanEmail,
        role: "admin",
        is_owner: 0
      }
    });
  } catch (error) {
    console.error("Error creating Admin:", error.message);

    if (error.code === "ER_DUP_ENTRY") {
      return res.status(409).json({
        message: "Email hii tayari imesajiliwa"
      });
    }

    return res.status(500).json({
      message: "Imeshindikana kutengeneza akaunti ya Admin"
    });
  }
});

// OWNER ONLY: List Admin accounts
app.get("/api/admins", requireRole("admin"), requireOwner, async (req, res) => {
  try {
    const [admins] = await db.query(
      `SELECT id, full_name, email, phone, role, is_owner, is_active, is_deleted, created_at
       FROM users
       WHERE role = 'admin' AND is_deleted = 0
       ORDER BY is_owner DESC, created_at DESC`
    );

    return res.json(admins);
  } catch (error) {
    console.error("Error fetching Admin accounts:", error.message);
    return res.status(500).json({
      message: "Imeshindikana kupata orodha ya Admin"
    });
  }
});


// OWNER ONLY: Suspend another Admin
app.put("/api/admins/:id/suspend", requireRole("admin"), requireOwner, async (req, res) => {
  try {
    const targetId = Number(req.params.id);

    if (!Number.isSafeInteger(targetId) || targetId <= 0 || targetId === Number(req.user.id)) {
      return res.status(400).json({ message: "Admin ID si sahihi au huwezi kujisimamisha." });
    }

    const [result] = await db.query(
      `UPDATE users
       SET is_active = 0
       WHERE id = ? AND role = 'admin' AND is_owner = 0 AND is_deleted = 0`,
      [targetId]
    );

    if (!result.affectedRows) {
      return res.status(404).json({ message: "Admin hajapatikana au hawezi kusimamishwa." });
    }

    await db.query(
      "UPDATE admin_login_otps SET consumed_at = UTC_TIMESTAMP() WHERE user_id = ? AND consumed_at IS NULL",
      [targetId]
    );

    return res.json({ message: "Admin amesimamishwa kikamilifu." });
  } catch (error) {
    console.error("Suspend Admin error:", error.message);
    return res.status(500).json({ message: "Imeshindikana kusimamisha Admin." });
  }
});

// OWNER ONLY: Reactivate another Admin
app.put("/api/admins/:id/activate", requireRole("admin"), requireOwner, async (req, res) => {
  try {
    const targetId = Number(req.params.id);

    if (!Number.isSafeInteger(targetId) || targetId <= 0 || targetId === Number(req.user.id)) {
      return res.status(400).json({ message: "Admin ID si sahihi." });
    }

    const [result] = await db.query(
      `UPDATE users
       SET is_active = 1
       WHERE id = ? AND role = 'admin' AND is_owner = 0 AND is_deleted = 0`,
      [targetId]
    );

    if (!result.affectedRows) {
      return res.status(404).json({ message: "Admin hajapatikana au amefutwa." });
    }

    return res.json({ message: "Admin amerejeshwa kikamilifu." });
  } catch (error) {
    console.error("Activate Admin error:", error.message);
    return res.status(500).json({ message: "Imeshindikana ku-activate Admin." });
  }
});

// OWNER ONLY: Permanently delete another Admin
app.delete("/api/admins/:id", requireRole("admin"), requireOwner, async (req, res) => {
  let connection;

  try {
    const targetId = Number(req.params.id);

    if (!Number.isSafeInteger(targetId) || targetId <= 0 || targetId === Number(req.user.id)) {
      return res.status(400).json({ message: "Admin ID si sahihi au huwezi kujifuta." });
    }

    connection = await db.getConnection();
    await connection.beginTransaction();

    const [admins] = await connection.query(
      `SELECT id FROM users
       WHERE id = ? AND role = 'admin' AND is_owner = 0 AND is_deleted = 0
       LIMIT 1 FOR UPDATE`,
      [targetId]
    );

    if (!admins.length) {
      await connection.rollback();
      return res.status(404).json({ message: "Admin hajapatikana au hawezi kufutwa." });
    }

    await connection.query("DELETE FROM admin_login_otps WHERE user_id = ?", [targetId]);
    await connection.query("DELETE FROM admin_login_otp_limits WHERE user_id = ?", [targetId]);
    await connection.query("DELETE FROM password_reset_tokens WHERE user_id = ?", [targetId]);
    await connection.query(
      "DELETE FROM users WHERE id = ? AND role = 'admin' AND is_owner = 0",
      [targetId]
    );
    await connection.commit();

    return res.json({ message: "Admin amefutwa kabisa." });
  } catch (error) {
    if (connection) {
      try {
        await connection.rollback();
      } catch (rollbackError) {
        console.error("Delete Admin rollback error:", rollbackError.message);
      }
    }
    console.error("Delete Admin error:", error.message);
    return res.status(500).json({ message: "Imeshindikana kufuta Admin." });
  } finally {
    connection?.release();
  }
});

// GET all users (passwords are never exposed)
app.get("/api/users", requireRole("admin"), async (req, res) => {
  try {
    const [users] = await db.query(
      "SELECT id, full_name, email, phone, address, role, created_at FROM users"
    );

    res.json(users);
  } catch (error) {
    console.error("Error fetching users:", error.message);

    res.status(500).json({
      message: "Failed to fetch users"
    });
  }
});

app.get("/api/customers", requireRole("admin"), async (req, res) => {
  try {
    const [customers] = await db.query(`
      SELECT
        u.id,
        u.full_name,
        u.email,
        u.phone,
        u.address,
        EXISTS(
          SELECT 1 FROM orders o
          WHERE o.customer_id = u.id AND o.status = 'Received'
        ) AS has_received_order,
        NOT EXISTS(
          SELECT 1 FROM orders o
          WHERE o.customer_id = u.id
            AND o.status NOT IN ('Received', 'Cancelled')
        ) AS has_active_orders
      FROM users u
      WHERE u.role = 'customer'
      ORDER BY u.id DESC
    `);

    res.json(customers);
  } catch (error) {
    console.error("Error fetching customers:", error.message);
    res.status(500).json({ message: "Imeshindikana kupata wateja" });
  }
});

app.delete("/api/customers/:id", requireRole("admin"), async (req, res) => {
  const customerId = Number(req.params.id);
  if (!Number.isSafeInteger(customerId) || customerId < 1) {
    return res.status(400).json({ message: "Akaunti ya mteja si sahihi" });
  }

  let connection;
  try {
    connection = await db.getConnection();
    await connection.beginTransaction();

    const [customers] = await connection.query(
      "SELECT id FROM users WHERE id = ? AND role = 'customer' FOR UPDATE",
      [customerId]
    );
    if (customers.length === 0) {
      await connection.rollback();
      return res.status(404).json({ message: "Mteja hajapatikana" });
    }

    const [orders] = await connection.query(
      `SELECT
         EXISTS(SELECT 1 FROM orders WHERE customer_id = ? AND status = 'Received') AS has_received_order,
         EXISTS(SELECT 1 FROM orders WHERE customer_id = ? AND status NOT IN ('Received', 'Cancelled')) AS has_active_orders`,
      [customerId, customerId]
    );
    if (!orders[0].has_received_order || orders[0].has_active_orders) {
      await connection.rollback();
      return res.status(409).json({
        message: "Mteja anaweza kuondolewa baada ya kupokea oda na kumaliza oda zake zote zinazoendelea",
      });
    }

    await connection.query(
      "DELETE FROM users WHERE id = ? AND role = 'customer'",
      [customerId]
    );
    await connection.commit();
    res.status(204).end();
  } catch (error) {
    if (connection) await connection.rollback();
    console.error("Error deleting customer:", error.message);
    res.status(500).json({ message: "Imeshindikana kuondoa akaunti ya mteja" });
  } finally {
    connection?.release();
  }
});

// GET all delivery staff
app.get("/api/delivery", requireRole("admin"), async (req, res) => {
  try {
    const [deliveryStaff] = await db.query(
      `SELECT id, full_name, email, phone, address, role, created_at
       FROM users
       WHERE role = 'delivery'
       ORDER BY id DESC`
    );

    res.json(deliveryStaff);
  } catch (error) {
    console.error("Error fetching delivery staff:", error.message);

    res.status(500).json({
      message: "Failed to fetch delivery staff"
    });
  }
});

// CREATE new user
app.post("/api/users", async (req, res) => {
  try {
    const { full_name, email, password, phone = null, address = null } = req.body;

    if (!full_name || !email || !password) {
      return res.status(400).json({
        message: "Full name, email and password are required"
      });
    }

    if (!/^\S+@\S+\.\S+$/.test(email)) {
      return res.status(400).json({ message: "Tafadhali weka email sahihi" });
    }

    if (!isStrongPassword(password)) {
      return res.status(400).json({ message: passwordRequirementsMessage });
    }

    const hashedPassword = await bcrypt.hash(password, 10);

const [result] = await db.query(
  `INSERT INTO users (full_name, email, phone, address, password, role)
   VALUES (?, ?, ?, ?, ?, ?)`,
  [
    full_name,
    email.toLowerCase(),
    phone,
    address,
    hashedPassword,
    "customer"
  ]
);

    res.status(201).json({
      message: "User created successfully",
      userId: result.insertId,
      token: signToken({ id: result.insertId, role: "customer", email: email.toLowerCase() })
    });

 } catch (error) {
  console.error("Error creating user:", error.message);
  if (error.code === "ER_DUP_ENTRY") {
    return res.status(409).json({ message: "Email hii tayari imesajiliwa" });
  }
  res.status(500).json({ message: "Imeshindikana kusajili akaunti" });
}
});

app.delete("/api/delivery/:id", requireRole("admin"), async (req, res) => {
  try {
    const { id } = req.params;

    const [result] = await db.query(
      "DELETE FROM users WHERE id = ? AND role = 'delivery'",
      [id]
    );

    if (result.affectedRows === 0) {
      return res.status(404).json({
        message: "Delivery account not found",
      });
    }

    res.json({
      message: "Delivery account deleted successfully",
    });
  } catch (error) {
    console.error("Delete delivery error:", error);

    res.status(500).json({
      message: "Failed to delete delivery account",
    });
  }
});

// ADMIN: ADD DELIVERY STAFF
app.post("/api/delivery", requireRole("admin"), async (req, res) => {
  try {
    const { full_name, email, password, phone = null, address = null } = req.body;

    if (!full_name || !email || !password) {
      return res.status(400).json({
        message: "Jina, email na password vinahitajika"
      });
    }

    if (!isStrongPassword(password)) {
      return res.status(400).json({
        message: passwordRequirementsMessage
      });
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    const [result] = await db.query(
      `INSERT INTO users
       (full_name, email, phone, address, password, role)
       VALUES (?, ?, ?, ?, ?, ?)`,
      [
        full_name,
        email.toLowerCase(),
        phone,
        address,
        hashedPassword,
        "delivery"
      ]
    );

    res.status(201).json({
      message: "Delivery account created successfully",
      userId: result.insertId
    });

  } catch (error) {
    console.error("Error creating delivery:", error.message);

    if (error.code === "ER_DUP_ENTRY") {
      return res.status(409).json({
        message: "Email hii tayari imesajiliwa"
      });
    }

    res.status(500).json({
      message: "Imeshindikana kutengeneza Delivery account"
    });
  }
});

// LOGIN USER
app.post("/api/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({
        message: "Email and password are required"
      });
    }

    const [users] = await db.query(
      "SELECT * FROM users WHERE (email = ? OR phone = ?) AND is_deleted = 0 LIMIT 1",
      [email.toLowerCase(), email]
    );

    if (users.length === 0) {
      return res.status(401).json({
        message: "Invalid email or password"
      });
    }

    const user = users[0];

    const passwordMatch = await bcrypt.compare(
      password,
      user.password
    );

    if (!passwordMatch) {
      return res.status(401).json({
        message: "Invalid email or password"
      });
    }

    if (user.role === "admin" && Number(user.is_active) !== 1) {
      return res.status(403).json({
        message: "Akaunti yako ya Admin imesimamishwa. Wasiliana na Owner Admin."
      });
    }

    const publicUser = {
      id: user.id,
      full_name: user.full_name,
      email: user.email,
      phone: user.phone,
      address: user.address,
      avatar: user.avatar,
      role: user.role,
      is_owner: Number(user.is_owner) === 1
    };

    if (user.role === "admin") {
      if (!user.email || !/^\S+@\S+\.\S+$/.test(user.email)) {
        return res.status(400).json({
          message: "Admin account needs a valid email address"
        });
      }

      const challenge = await sendAdminLoginOtp(user);

      return res.json({
        message: "Verification code sent to your email",
        requiresOtp: true,
        challengeId: challenge.challengeId,
        emailHint: challenge.emailHint,
        user: publicUser
      });
    }

    return res.json({
      message: "Login successful",
      token: signToken({
        id: user.id,
        role: user.role,
        email: user.email
      }),
      user: publicUser
    });

  } catch (error) {
    console.error("Login error:", error.message);

    if (error.message === "OTP_COOLDOWN") {
      return res.status(429).json({
        message: "Please wait 30 seconds before requesting another code."
      });
    }

    if (error.message === "OTP_LIMIT_REACHED") {
      return res.status(429).json({
        message: "You have reached the OTP limit. Please try again after 15 minutes."
      });
    }

    if (error.message === "OTP_LIMIT_STATE_MISSING") {
      return res.status(503).json({
        message: "OTP service temporarily unavailable. Please try again."
      });
    }

    return res.status(500).json({
      message: "Login failed"
    });
  }
});


// VERIFY ADMIN LOGIN OTP
app.post("/api/admin/verify-otp", async (req, res) => {
  const challengeId = typeof req.body?.challengeId === "string"
    ? req.body.challengeId
    : "";
  const otp = typeof req.body?.otp === "string"
    ? req.body.otp
    : "";

  if (
    !/^[0-9a-f-]{36}$/i.test(challengeId) ||
    !/^\d{6}$/.test(otp)
  ) {
    return res.status(400).json({
      message: "Verification code is invalid or expired"
    });
  }

  let connection;

  try {
    connection = await db.getConnection();
    await connection.beginTransaction();

    const [rows] = await connection.query(
      `SELECT o.challenge_id, o.user_id, o.otp_hash,
              o.attempts, o.consumed_at, o.expires_at,
              u.id, u.full_name, u.email, u.phone,
              u.address, u.avatar, u.role, u.is_owner
       FROM admin_login_otps o
       JOIN users u ON u.id = o.user_id
       WHERE o.challenge_id = ?
         AND o.expires_at > UTC_TIMESTAMP()
         AND u.is_active = 1
         AND u.is_deleted = 0
       LIMIT 1
       FOR UPDATE`,
      [challengeId]
    );

    const record = rows[0];

    if (
      !record ||
      record.role !== "admin" ||
      record.consumed_at ||
      record.attempts >= 5
    ) {
      await connection.rollback();
      return res.status(401).json({
        message: "Verification code is invalid or expired"
      });
    }

    const submittedHash = crypto
      .createHash("sha256")
      .update(`${challengeId}:${otp}`)
      .digest("hex");

    const expected = Buffer.from(record.otp_hash, "hex");
    const actual = Buffer.from(submittedHash, "hex");

    if (
      expected.length !== actual.length ||
      !crypto.timingSafeEqual(expected, actual)
    ) {
      await connection.query(
        `UPDATE admin_login_otps
         SET attempts = attempts + 1
         WHERE challenge_id = ?`,
        [challengeId]
      );

      await connection.commit();

      return res.status(401).json({
        message: "Verification code is invalid or expired"
      });
    }

    const [consumeResult] = await connection.query(
      `UPDATE admin_login_otps
       SET consumed_at = UTC_TIMESTAMP()
       WHERE challenge_id = ?
         AND consumed_at IS NULL
         AND attempts < 5
         AND expires_at > UTC_TIMESTAMP()`,
      [challengeId]
    );

    if (consumeResult.affectedRows !== 1) {
      await connection.rollback();
      return res.status(401).json({
        message: "Verification code is invalid or expired"
      });
    }

    await connection.commit();

    const user = {
      id: record.id,
      full_name: record.full_name,
      email: record.email,
      phone: record.phone,
      address: record.address,
      avatar: record.avatar,
      role: record.role,
      is_owner: Number(record.is_owner) === 1
    };

    return res.json({
      message: "Login successful",
      token: signToken({
        id: user.id,
        role: user.role,
        email: user.email
      }),
      user
    });

  } catch (error) {
    if (connection) {
      try {
        await connection.rollback();
      } catch {}
    }

    console.error("Admin OTP verification error:", error.message);

    return res.status(500).json({
      message: "Unable to verify login code"
    });

  } finally {
    connection?.release();
  }
});

// RESEND ADMIN LOGIN OTP
app.post("/api/admin/resend-otp", async (req, res) => {
  const challengeId = typeof req.body?.challengeId === "string"
    ? req.body.challengeId
    : "";

  if (!/^[0-9a-f-]{36}$/i.test(challengeId)) {
    return res.status(400).json({
      message: "Invalid verification request"
    });
  }

  try {
    const [rows] = await db.query(
      `SELECT u.id, u.full_name, u.email, u.role
       FROM admin_login_otps o
       JOIN users u ON u.id = o.user_id
       WHERE o.challenge_id = ?
         AND o.consumed_at IS NULL
         AND o.expires_at > UTC_TIMESTAMP()
         AND o.attempts < 5
         AND u.role = 'admin'
         AND u.is_active = 1
         AND u.is_deleted = 0
       LIMIT 1`,
      [challengeId]
    );

    if (!rows.length) {
      return res.status(401).json({
        message: "Verification session is invalid or expired. Please login again."
      });
    }

    const challenge = await sendAdminLoginOtp(rows[0]);

    return res.json({
      message: "A new verification code has been sent.",
      requiresOtp: true,
      challengeId: challenge.challengeId,
      emailHint: challenge.emailHint
    });
  } catch (error) {
    console.error("Admin OTP resend error:", error.message);

    if (error.message === "OTP_COOLDOWN") {
      return res.status(429).json({
        message: "Please wait 30 seconds before requesting another code."
      });
    }

    if (error.message === "OTP_LIMIT_REACHED") {
      return res.status(429).json({
        message: "You have reached the OTP limit. Please try again after 15 minutes."
      });
    }

    return res.status(500).json({
      message: "Unable to resend verification code"
    });
  }
});

app.post("/api/password/forgot", async (req, res) => {
  const email = typeof req.body?.email === "string"
    ? req.body.email.trim().toLowerCase()
    : "";
  if (!/^\S+@\S+\.\S+$/.test(email)) {
    return res.status(400).json({ message: "Tafadhali weka email sahihi" });
  }

  try {
    const [users] = await db.query(
      "SELECT id FROM users WHERE email = ? AND is_deleted = 0 LIMIT 1",
      [email]
    );

    if (users.length > 0) {
      const token = crypto.randomBytes(32).toString("hex");
      const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
      const frontendUrl = process.env.FRONTEND_URL || "http://localhost:5173";
      const resetUrl = new URL("/", frontendUrl);
      resetUrl.searchParams.set("resetToken", token);

      await db.query(
        "DELETE FROM password_reset_tokens WHERE user_id = ?",
        [users[0].id]
      );
      await db.query(
        `INSERT INTO password_reset_tokens (token_hash, user_id, expires_at)
         VALUES (?, ?, DATE_ADD(UTC_TIMESTAMP(), INTERVAL 1 HOUR))`,
        [tokenHash, users[0].id]
      );

      try {
        await sendEmail({
          to: email,
          subject: "Reset your Holland Restaurant password",
          text: `Use this link within one hour to reset your password: ${resetUrl}`,
          html: `<p>Use the link below within one hour to reset your Holland Restaurant password.</p><p><a href="${resetUrl}">Reset password</a></p><p>If you did not request this, you can ignore this email.</p>`,
        });
      } catch (error) {
        await db.query(
          "DELETE FROM password_reset_tokens WHERE token_hash = ?",
          [tokenHash]
        );
        console.error("Password reset email error:", error.message);
        return res.status(502).json({
          message: "Imeshindikana kutuma barua pepe ya kubadilisha nenosiri"
        });
      }
    }

    res.json({
      message: "If an account exists for that email, a reset link has been sent."
    });
  } catch (error) {
    console.error("Password reset request error:", error.message);
    res.status(500).json({
      message: "Imeshindikana kuomba kubadilisha nenosiri"
    });
  }
});

app.post("/api/password/reset", async (req, res) => {
  const { token, password } = req.body || {};
  if (typeof token !== "string" || !/^[a-f0-9]{64}$/i.test(token)) {
    return res.status(400).json({ message: "Kiungo si sahihi au muda wake umeisha" });
  }
  if (!isStrongPassword(password)) {
    return res.status(400).json({ message: passwordRequirementsMessage });
  }

  let connection;
  try {
    const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
    connection = await db.getConnection();
    await connection.beginTransaction();
    const [tokens] = await connection.query(
      `SELECT user_id FROM password_reset_tokens
       WHERE token_hash = ? AND expires_at > UTC_TIMESTAMP()
       FOR UPDATE`,
      [tokenHash]
    );

    if (tokens.length === 0) {
      await connection.rollback();
      return res.status(400).json({ message: "Kiungo si sahihi au muda wake umeisha" });
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    const userId = tokens[0].user_id;
    const [result] = await connection.query(
      "UPDATE users SET password = ? WHERE id = ?",
      [hashedPassword, userId]
    );
    if (result.affectedRows === 0) {
      await connection.rollback();
      return res.status(400).json({ message: "Kiungo si sahihi au muda wake umeisha" });
    }
    await connection.query(
      "DELETE FROM password_reset_tokens WHERE user_id = ?",
      [userId]
    );
    await connection.commit();
    res.json({ message: "Nenosiri limebadilishwa vizuri" });
  } catch (error) {
    if (connection) {
      try {
        await connection.rollback();
      } catch (rollbackError) {
        console.error("Password reset rollback error:", rollbackError.message);
      }
    }
    console.error("Password reset error:", error.message);
    res.status(500).json({
      message: "Imeshindikana kubadilisha nenosiri"
    });
  } finally {
    if (connection) connection.release();
  }
});

// GET all products
app.get("/api/products", async (req, res) => {
  try {
    const [products] = await db.query(
      "SELECT * FROM products ORDER BY id DESC"
    );

    res.json(products);

  } catch (error) {
    console.error("Error fetching products:", error.message);

    res.status(500).json({
      message: "Failed to fetch products"
    });
  }
});

app.post("/api/products", requireRole("admin"), async (req, res) => {
  try {
    const {
      name,
      description = "",
      price,
      image = "",
      category = "Foods",
      prepTime = "15-20 min",
      available = true,
      availableUntil = null,
      availabilityMessage = "",
    } = req.body;

    if (!name || !Number.isFinite(Number(price)) || Number(price) < 0) {
      return res.status(400).json({ message: "Jina na bei sahihi vinahitajika" });
    }

    const [result] = await db.query(
      `INSERT INTO products (name, description, price, image, category, prep_time, available, available_until, availability_message)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        name.trim(),
        description.trim(),
        Number(price),
        image.trim(),
        category.trim(),
        prepTime.trim(),
        Boolean(available),
        availableUntil ? new Date(availableUntil).toISOString().slice(0, 19).replace("T", " ") : null,
        availabilityMessage ? String(availabilityMessage).trim().slice(0, 255) : null,
      ]
    );
    const [products] = await db.query("SELECT * FROM products WHERE id = ?", [result.insertId]);
    res.status(201).json(products[0]);
  } catch (error) {
    console.error("Error creating product:", error.message);
    res.status(500).json({ message: "Imeshindikana kuongeza bidhaa" });
  }
});

app.put("/api/products/:id", requireRole("admin"), async (req, res) => {
  try {
    const {
      name,
      description = "",
      price,
      image = "",
      category = "Foods",
      prepTime = "15-20 min",
      available = true,
      availableUntil = null,
      availabilityMessage = "",
    } = req.body;

    if (!name || !Number.isFinite(Number(price)) || Number(price) < 0) {
      return res.status(400).json({ message: "Jina na bei sahihi vinahitajika" });
    }

    const [result] = await db.query(
      `UPDATE products SET name = ?, description = ?, price = ?, image = ?, category = ?, prep_time = ?, available = ?, available_until = ?, availability_message = ? WHERE id = ?`,
      [
        name.trim(),
        description.trim(),
        Number(price),
        image.trim(),
        category.trim(),
        prepTime.trim(),
        Boolean(available),
        availableUntil ? new Date(availableUntil).toISOString().slice(0, 19).replace("T", " ") : null,
        availabilityMessage ? String(availabilityMessage).trim().slice(0, 255) : null,
        req.params.id,
      ]
    );
    if (result.affectedRows === 0) return res.status(404).json({ message: "Bidhaa haijapatikana" });
    const [products] = await db.query("SELECT * FROM products WHERE id = ?", [req.params.id]);
    res.json(products[0]);
  } catch (error) {
    console.error("Error updating product:", error.message);
    res.status(500).json({ message: "Imeshindikana kusasisha bidhaa" });
  }
});

app.delete("/api/products/:id", requireRole("admin"), async (req, res) => {
  try {
    const [result] = await db.query("DELETE FROM products WHERE id = ?", [req.params.id]);
    if (result.affectedRows === 0) return res.status(404).json({ message: "Bidhaa haijapatikana" });
    res.status(204).end();
  } catch (error) {
    console.error("Error deleting product:", error.message);
    res.status(500).json({ message: "Imeshindikana kufuta bidhaa" });
  }
});

const PORT = Number(process.env.PORT || 5000);

ensureSchema()
  .then(() => {
    app.listen(PORT, () => console.log(`Server running on http://localhost:${PORT}`));
  })
  .catch((error) => {
    console.error("Unable to prepare the database:", error.message);
    process.exit(1);
  });
