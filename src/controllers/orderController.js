import crypto from "crypto";
import { Resend } from "resend";
import db from "../db.js";

const normalizeOrder = (row) => {
  const createdAt = new Date(row.created_at);
  return ({
  id: row.order_code,
  orderNumber: row.id,
  customerName: row.customer_name,
  customerUsername: row.customer_username,
  customerPhone: row.customer_phone,
  customerAddress: row.customer_address,
  createdAt: row.created_at,
  date: createdAt.toLocaleDateString("en-GB"),
  time: createdAt.toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
  }),
  category: row.category,
  status: row.status,
  assignedTo: row.assigned_name || "Unassigned",
  assignedToId: row.assigned_to,
  deliveryPhone: row.assigned_phone || "",
  paymentMethod: row.payment_method,
  paymentPhone: row.payment_phone,
  paymentStatus: row.payment_status,
  paymentReference: row.payment_reference || "",
  items: typeof row.items === "string" ? JSON.parse(row.items) : row.items,
  subtotal: Number(row.subtotal),
  fee: Number(row.fee),
  total: Number(row.total),
  specialNotes: row.special_notes || "",
  });
};

const orderSelect = `
  SELECT o.*, u.full_name AS assigned_name, u.phone AS assigned_phone
  FROM orders o
  LEFT JOIN users u ON u.id = o.assigned_to
`;

const sendOrderNotificationEmail = async (orderData) => {
  const { RESEND_API_KEY, RESEND_FROM, FRONTEND_URL } = process.env;

  if (!RESEND_API_KEY || !RESEND_FROM) {
    console.warn("Order email skipped: Resend configuration is incomplete.");
    return;
  }

  const [admins] = await db.query(
    "SELECT email FROM users WHERE role = 'admin' AND email IS NOT NULL AND email <> ''"
  );

  const recipients = admins.map((admin) => admin.email.trim()).filter(Boolean);

  if (recipients.length === 0) {
    console.warn("Order email skipped: No Admin email addresses found.");
    return;
  }

  const itemList = Array.isArray(orderData.items)
    ? orderData.items.map((item) =>
        `- ${item.name} x${item.quantity} (${Number(item.price).toLocaleString("en-US")} TZS)`
      ).join("\n")
    : "- No item details";

  const escapeHtml = (value) =>
    String(value ?? "").replace(/[&<>"']/g, (char) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
    })[char]);

  const orderUrl = new URL(FRONTEND_URL || "http://localhost:5173");
  orderUrl.searchParams.set("orderCode", orderData.orderCode);

  const resend = new Resend(RESEND_API_KEY);
  const { data, error } = await resend.emails.send({
    from: RESEND_FROM,
    to: recipients,
    subject: `New Holland Restaurant order: ${orderData.orderCode}`,
    text: `New order received.\nOrder: ${orderData.orderCode}\nCustomer: ${orderData.customerName}\nPhone: ${orderData.customerPhone}\nAddress: ${orderData.customerAddress}\nPayment: ${orderData.paymentMethod} (${orderData.paymentStatus})\nTotal: ${Number(orderData.total).toLocaleString("en-US")} TZS\n\nItems:\n${itemList}\n\nReview: ${orderUrl.toString()}`,
    html: `
      <div style="font-family:Arial,sans-serif;line-height:1.6;color:#1f2937">
        <h2>New Holland Restaurant order</h2>
        <p><strong>Order:</strong> ${escapeHtml(orderData.orderCode)}</p>
        <p><strong>Customer:</strong> ${escapeHtml(orderData.customerName)}</p>
        <p><strong>Phone:</strong> ${escapeHtml(orderData.customerPhone)}</p>
        <p><strong>Address:</strong> ${escapeHtml(orderData.customerAddress || "Not provided")}</p>
        <p><strong>Payment:</strong> ${escapeHtml(orderData.paymentMethod)} (${escapeHtml(orderData.paymentStatus)})</p>
        <p><strong>Total:</strong> ${Number(orderData.total).toLocaleString("en-US")} TZS</p>
        <p><strong>Items:</strong></p>
        <ul>${Array.isArray(orderData.items) ? orderData.items.map((item) =>
          `<li>${escapeHtml(item.name)} x${escapeHtml(item.quantity)} (${Number(item.price).toLocaleString("en-US")} TZS)</li>`
        ).join("") : "<li>No item details</li>"}</ul>
        <p><strong>Special notes:</strong> ${escapeHtml(orderData.specialNotes || "None")}</p>
        <p><a href="${escapeHtml(orderUrl.toString())}">Open system and review order</a></p>
      </div>
    `,
  });

  if (error) throw new Error(error.message);
  console.log("New order email sent to Admin recipients:", data?.id);
};

export const getOrders = async (req, res) => {
  try {
    let query = `${orderSelect} ORDER BY o.created_at DESC`;
    let params = [];

    if (req.user.role === "customer") {
      query = `${orderSelect} WHERE o.customer_id = ? ORDER BY o.created_at DESC`;
      params = [req.user.id];
    } else if (req.user.role === "delivery") {
      query = `${orderSelect} WHERE o.assigned_to = ? ORDER BY o.created_at DESC`;
      params = [req.user.id];
    }

    const [rows] = await db.query(query, params);
    res.json(rows.map(normalizeOrder));
  } catch (error) {
    console.error("Error fetching orders:", error.message);
    res.status(500).json({ message: "Imeshindikana kupata oda" });
  }
};

export const createOrder = async (req, res) => {
  try {
    const {
      paymentMethod,
      paymentPhone = "",
      paymentReference = "",
      specialNotes = "",
      items,
      subtotal,
      fee,
      total,
    } = req.body;

    if (!Array.isArray(items) || items.length === 0) {
      return res.status(400).json({ message: "Oda lazima iwe na bidhaa" });
    }

    if (items.length > 100) {
      return res.status(400).json({ message: "Oda ina bidhaa nyingi kupita kiasi" });
    }
    const invalidItem = items.some((item) => {
      if (!item || typeof item !== "object") return true;
      const quantity = Number(item.quantity);
      const price = Number(item.price);
      return !item.name || String(item.name).length > 255 ||
        !Number.isInteger(quantity) || quantity < 1 || quantity > 99 ||
        !Number.isFinite(price) || price < 0;
    });
    if (invalidItem) {
      return res.status(400).json({ message: "Oda ina bidhaa au idadi isiyo sahihi" });
    }
    const cleanItems = items.map((item) => ({
        id: item.id,
        name: String(item.name),
        category: String(item.category || ""),
        price: Number(item.price),
        quantity: Number(item.quantity),
        image: String(item.image || ""),
      }));

    const productIds = cleanItems
      .map((item) => item.id)
      .filter((value) => value !== undefined && value !== null && value !== "");

    if (productIds.length > 0) {
      const placeholders = productIds.map(() => "?").join(", ");
      const [products] = await db.query(
        `SELECT id, name, available, available_until, availability_message FROM products WHERE id IN (${placeholders})`,
        productIds
      );

      const productMap = new Map(products.map((product) => [String(product.id), product]));
      const unavailableItem = cleanItems.find((item) => {
        const product = productMap.get(String(item.id));
        if (!product) return true;
        const isAvailable = Boolean(product.available);
        const until = product.available_until ? new Date(product.available_until) : null;
        const isTemporarilyUnavailable = until && until.getTime() > Date.now();
        return !isAvailable || isTemporarilyUnavailable;
      });

      if (unavailableItem) {
        const product = productMap.get(String(unavailableItem.id));
        const message = product?.availability_message || "Hii bidhaa haipatikani kwa sasa. Tafadhali subiri au wasiliana na admin.";
        return res.status(409).json({ message });
      }
    }

    const numericSubtotal = Number(subtotal);
    const numericFee = Number(fee);
    const numericTotal = Number(total);
    if (
      !Number.isFinite(numericSubtotal) ||
      !Number.isFinite(numericFee) ||
      !Number.isFinite(numericTotal) ||
      numericSubtotal < 0 ||
      numericFee < 0 ||
      numericTotal !== numericSubtotal + numericFee ||
      cleanItems.reduce((sum, item) => sum + item.price * item.quantity, 0) !== numericSubtotal
    ) {
      return res.status(400).json({ message: "Jumla ya malipo si sahihi" });
    }

    const [users] = await db.query(
      "SELECT id, full_name, email, phone, address FROM users WHERE id = ?",
      [req.user.id]
    );
    if (users.length === 0) {
      return res.status(401).json({ message: "Akaunti haijapatikana" });
    }

    const method = String(paymentMethod || "");
    const manualMobileMoneyMethods = [
      "Tigo Pesa (Manual)",
      "M-Pesa (Manual)",
      "Airtel Money (Manual)",
      "Halo Pesa (Manual)",
    ];
    const isManualMobileMoney = manualMobileMoneyMethods.includes(method);
    if (!isManualMobileMoney && method !== "Lipa Baadaye (Cash on Delivery)") {
      return res.status(400).json({ message: "Njia hii ya malipo haipatikani kwa sasa" });
    }
    const reference = String(paymentReference).trim();
    if (
      isManualMobileMoney &&
      !/^[A-Z0-9-]{6,40}$/i.test(reference)
    ) {
      return res.status(400).json({ message: "Weka transaction ID sahihi ya Tigo Pesa" });
    }

    const customer = users[0];
    const orderCode = `ORD-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const paymentStatus = isManualMobileMoney
      ? "Pending Verification"
      : "Pending (Cash)";
    let result;
    try {
      [result] = await db.query(
        `INSERT INTO orders
       (order_code, customer_id, customer_name, customer_username, customer_phone,
        customer_address, category, status, payment_method, payment_phone,
        payment_status, payment_reference, items, subtotal, fee, total, special_notes)
       VALUES (?, ?, ?, ?, ?, ?, ?, 'Pending', ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          orderCode,
          customer.id,
          customer.full_name,
          `@${customer.email.split("@")[0]}`,
          paymentPhone || customer.phone || "",
          customer.address || "",
          cleanItems[0].category || "Foods",
          method,
          paymentPhone,
          paymentStatus,
          isManualMobileMoney ? reference.toUpperCase() : null,
          JSON.stringify(cleanItems),
          numericSubtotal,
          numericFee,
          numericTotal,
          String(specialNotes).slice(0, 1000),
        ]
      );
    } catch (error) {
      if (error.code === "ER_DUP_ENTRY" && isManualMobileMoney) {
        return res.status(409).json({ message: "Transaction ID hii imetumika tayari" });
      }
      throw error;
    }

    const [rows] = await db.query(`${orderSelect} WHERE o.id = ?`, [result.insertId]);
    const createdOrder = normalizeOrder(rows[0]);

    try {
      await sendOrderNotificationEmail({
        orderCode: createdOrder.id,
        customerName: createdOrder.customerName,
        customerPhone: createdOrder.customerPhone,
        customerAddress: createdOrder.customerAddress,
        paymentMethod: createdOrder.paymentMethod,
        paymentStatus: createdOrder.paymentStatus,
        total: createdOrder.total,
        specialNotes: createdOrder.specialNotes,
        items: createdOrder.items,
      });
    } catch (emailError) {
      console.error("Error sending order notification email:", emailError.message);
    }

    res.status(201).json(createdOrder);
  } catch (error) {
    console.error("Error creating order:", error.message);
    res.status(500).json({ message: "Imeshindikana kuunda oda" });
  }
};

export const confirmPayment = async (req, res) => {
  try {
    const [orders] = await db.query(
      "SELECT id, payment_status, payment_reference, payment_method FROM orders WHERE order_code = ?",
      [req.params.id]
    );
    const order = orders[0];
    if (!order) return res.status(404).json({ message: "Oda haijapatikana" });
    const isMobilePayment =
      order.payment_status === "Pending Verification" &&
      Boolean(order.payment_reference);
    const isCashOnDelivery =
      order.payment_status === "Pending (Cash)" &&
      order.payment_method === "Lipa Baadaye (Cash on Delivery)";
    if (!isMobilePayment && !isCashOnDelivery) {
      return res.status(409).json({ message: "Oda hii haina malipo yanayosubiri uthibitisho" });
    }

    const [result] = await db.query(
      `UPDATE orders
       SET payment_status = 'Paid', payment_verified_by = ?, payment_verified_at = CURRENT_TIMESTAMP
       WHERE id = ? AND payment_status = ?`,
      [req.user.id, order.id, order.payment_status]
    );
    if (result.affectedRows === 0) {
      return res.status(409).json({ message: "Malipo ya oda hii tayari yamethibitishwa" });
    }
    const [updated] = await db.query(`${orderSelect} WHERE o.id = ?`, [order.id]);
    res.json(normalizeOrder(updated[0]));
  } catch (error) {
    console.error("Error confirming payment:", error.message);
    res.status(500).json({ message: "Imeshindikana kuthibitisha malipo" });
  }
};

export const rejectPayment = async (req, res) => {
  try {
    const [orders] = await db.query(
      "SELECT id, payment_status, payment_reference, payment_method FROM orders WHERE order_code = ?",
      [req.params.id]
    );
    const order = orders[0];
    if (!order) return res.status(404).json({ message: "Oda haijapatikana" });
    const isMobilePayment =
      order.payment_status === "Pending Verification" &&
      Boolean(order.payment_reference);
    const isCashOnDelivery =
      order.payment_status === "Pending (Cash)" &&
      order.payment_method === "Lipa Baadaye (Cash on Delivery)";
    if (!isMobilePayment && !isCashOnDelivery) {
      return res.status(409).json({ message: "Oda hii haina malipo yanayosubiri uamuzi" });
    }

    const [result] = await db.query(
      `UPDATE orders
       SET payment_status = 'Rejected', payment_rejected_by = ?, payment_rejected_at = CURRENT_TIMESTAMP
       WHERE id = ? AND payment_status = ?`,
      [req.user.id, order.id, order.payment_status]
    );
    if (result.affectedRows === 0) {
      return res.status(409).json({ message: "Malipo ya oda hii tayari yamefanyiwa uamuzi" });
    }
    const [updated] = await db.query(`${orderSelect} WHERE o.id = ?`, [order.id]);
    res.json(normalizeOrder(updated[0]));
  } catch (error) {
    console.error("Error rejecting payment:", error.message);
    res.status(500).json({ message: "Imeshindikana kukataa malipo" });
  }
};

export const updateOrder = async (req, res) => {
  try {
    const { id } = req.params;
    const { status, specialNotes } = req.body;
    const [matches] = await db.query("SELECT * FROM orders WHERE order_code = ?", [id]);
    const order = matches[0];
    if (!order) return res.status(404).json({ message: "Oda haijapatikana" });

    if (req.user.role === "customer") {
      if (Number(order.customer_id) !== Number(req.user.id)) {
        return res.status(403).json({ message: "Huruhusiwi kubadilisha oda hii" });
      }

      if (status === "Received") {
        if (order.status !== "Delivered") {
          return res.status(409).json({ message: "Unaweza kuthibitisha kupokea oda baada ya kukabidhiwa" });
        }
        const [result] = await db.query(
          "UPDATE orders SET status = 'Received' WHERE id = ? AND status = 'Delivered'",
          [order.id]
        );
        if (result.affectedRows === 0) {
          return res.status(409).json({ message: "Oda hii tayari imesasishwa" });
        }
      } else {
        if (order.status !== "Pending" || (status !== undefined && status !== "Pending")) {
          return res.status(403).json({ message: "Huruhusiwi kubadilisha oda hii" });
        }
        await db.query(
          "UPDATE orders SET special_notes = ? WHERE id = ? AND status = 'Pending'",
          [String(specialNotes ?? order.special_notes).slice(0, 1000), order.id]
        );
      }
    } else if (req.user.role === "delivery") {
      if (
        Number(order.assigned_to) !== Number(req.user.id) ||
        !["Out for Delivery", "Delivered"].includes(status)
      ) {
        return res.status(403).json({ message: "Huruhusiwi kubadilisha oda hii" });
      }
      await db.query("UPDATE orders SET status = ? WHERE id = ?", [status, order.id]);
    } else if (req.user.role === "admin") {
      const allowedStatuses = ["Pending", "Preparing", "Out for Delivery", "Delivered", "Cancelled"];
      if (status !== undefined && !allowedStatuses.includes(status)) {
        return res.status(400).json({ message: "Hali ya oda si sahihi" });
      }
      if (
        status &&
        !["Pending", "Cancelled"].includes(status) &&
        order.payment_status !== "Paid"
      ) {
        return res.status(409).json({ message: "Thibitisha malipo kabla ya kuanza kuandaa oda" });
      }
      await db.query(
        "UPDATE orders SET status = COALESCE(?, status), special_notes = COALESCE(?, special_notes) WHERE id = ?",
        [status ?? null, specialNotes === undefined ? null : String(specialNotes).slice(0, 1000), order.id]
      );
    } else {
      return res.status(403).json({ message: "Huruhusiwi kubadilisha oda" });
    }

    const [rows] = await db.query(`${orderSelect} WHERE o.id = ?`, [order.id]);
    res.json(normalizeOrder(rows[0]));
  } catch (error) {
    console.error("Error updating order:", error.message);
    res.status(500).json({ message: "Imeshindikana kusasisha oda" });
  }
};

export const assignOrder = async (req, res) => {
  try {
    const { id } = req.params;
    const staffId = Number(req.body.staffId);
    if (!Number.isInteger(staffId) || staffId < 1) {
      return res.status(400).json({ message: "Chagua mfanyakazi sahihi" });
    }

    const [orders] = await db.query("SELECT id FROM orders WHERE order_code = ?", [id]);
    if (orders.length === 0) return res.status(404).json({ message: "Oda haijapatikana" });

    const [payment] = await db.query(
      "SELECT payment_status FROM orders WHERE id = ?",
      [orders[0].id]
    );
    if (payment[0].payment_status !== "Paid") {
      return res.status(409).json({ message: "Thibitisha malipo kabla ya kugawa oda" });
    }

    const [staff] = await db.query(
      "SELECT id, full_name, email FROM users WHERE id = ? AND role = 'delivery'",
      [staffId]
    );
    if (staff.length === 0) return res.status(404).json({ message: "Delivery staff hajapatikana" });

    await db.query(
      "UPDATE orders SET assigned_to = ?, status = 'Out for Delivery' WHERE id = ?",
      [staffId, orders[0].id]
    );

    const [updated] = await db.query(`${orderSelect} WHERE o.id = ?`, [orders[0].id]);
    const assignedOrder = normalizeOrder(updated[0]);

    try {
      const { RESEND_API_KEY, RESEND_FROM, FRONTEND_URL } = process.env;

      if (RESEND_API_KEY && RESEND_FROM && staff[0].email) {
        const resend = new Resend(RESEND_API_KEY);
        const orderUrl = new URL(FRONTEND_URL || "http://localhost:5173");
        orderUrl.searchParams.set("orderCode", assignedOrder.id);

        const { data, error } = await resend.emails.send({
          from: RESEND_FROM,
          to: [staff[0].email],
          subject: `New delivery assignment: ${assignedOrder.id}`,
          text: `Hello ${staff[0].full_name},\\n\\nAn order has been assigned to you.\\nOrder: ${assignedOrder.id}\\nCustomer: ${assignedOrder.customerName}\\nPhone: ${assignedOrder.customerPhone}\\nAddress: ${assignedOrder.customerAddress}\\nTotal: ${assignedOrder.total} TZS\\n\\nOpen the system: ${orderUrl.toString()}`,
        });

        if (error) throw new Error(error.message);
        console.log("Delivery assignment email sent:", data?.id);
      } else {
        console.warn("Delivery email skipped: Resend configuration or staff email is missing.");
      }
    } catch (emailError) {
      console.error("Error sending delivery assignment email:", emailError.message);
    }

    return res.json(assignedOrder);
  } catch (error) {
    console.error("Error assigning order:", error.message);
    res.status(500).json({ message: "Imeshindikana kumpa oda delivery staff" });
  }
};

export const deleteOrder = async (req, res) => {
  try {
    const [orders] = await db.query(
      "SELECT id, status FROM orders WHERE order_code = ?",
      [req.params.id]
    );
    if (orders.length === 0) {
      return res.status(404).json({ message: "Oda haijapatikana" });
    }
    if (orders[0].status !== "Received") {
      return res.status(409).json({ message: "Oda inaweza kufutwa baada ya mteja kuthibitisha kuwa ameipokea" });
    }
    const [result] = await db.query(
      "DELETE FROM orders WHERE id = ? AND status = 'Received'",
      [orders[0].id]
    );
    if (result.affectedRows === 0) {
      return res.status(409).json({ message: "Hali ya oda imebadilika; ionyeshe upya kisha ujaribu tena" });
    }
    res.status(204).end();
  } catch (error) {
    console.error("Error deleting order:", error.message);
    res.status(500).json({ message: "Imeshindikana kufuta oda" });
  }
};
