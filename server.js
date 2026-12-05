const express = require("express");
const crypto = require("crypto");

const app = express();
app.use(express.json());

// Cambia "*" por el dominio donde alojes tu app cuando pases a producción
app.use((req, res, next) => {
  res.header("Access-Control-Allow-Origin", "*");
  res.header("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
  res.header("Access-Control-Allow-Headers", "Content-Type, x-webhook-secret");
  if (req.method === "OPTIONS") return res.sendStatus(200);
  next();
});

const WEBHOOK_SECRET = process.env.WEBHOOK_SECRET || "cambia_este_secreto";
const MAX_ACTIVATIONS = Number(process.env.MAX_ACTIVATIONS || 2);

// En producción, guarda esto en una base de datos persistente (Supabase, Postgres, SQLite, etc.)
const licenses = new Map();

function createKey() {
  const chunk = () => crypto.randomBytes(2).toString("hex").toUpperCase();
  return `DCA-${chunk()}-${chunk()}-${chunk()}`;
}

// Endpoint de salud para verificar que el servidor está vivo
app.get("/health", (req, res) => {
  res.json({ ok: true });
});

// 1) Webhook de compra: genera y registra la licencia
app.post("/api/webhooks/purchase", (req, res) => {
  const secret = req.headers["x-webhook-secret"];
  if (secret !== WEBHOOK_SECRET) {
    return res.status(401).json({ valid: false, status: "invalid", reason: "Firma inválida" });
  }

  const body = req.body || {};
  const orderId = String(body.orderId || body.id || body.order_id || "").trim();
  const buyerEmail = body.buyerEmail || body.email || body.customer_email || null;
  const status = String(body.status || body.payment_status || "paid").toLowerCase();

  if (!["paid", "completed", "approved", "succeeded"].includes(status)) {
    return res.status(200).json({ ignored: true, reason: "Compra no aprobada" });
  }

  if (!orderId) {
    return res.status(400).json({ error: "Falta orderId" });
  }

  // Evita generar dos licencias distintas si el webhook se reenvía
  for (const existing of licenses.values()) {
    if (existing.orderId === orderId) {
      return res.status(200).json({ licenseKey: existing.key, duplicate: true });
    }
  }

  const key = createKey();
  const record = {
    key,
    orderId,
    buyerEmail,
    status: "active", // active | revoked | expired
    expiresAt: null, // opcional: timestamp en ms si quieres licencias con vencimiento
    activations: 0,
    maxActivations: MAX_ACTIVATIONS,
    devices: [],
    createdAt: new Date().toISOString(),
  };

  licenses.set(key, record);

  // Aquí puedes enviar `key` por correo o mostrarla en tu flujo post-compra
  return res.status(201).json({
    licenseKey: key,
    orderId,
    maxActivations: MAX_ACTIVATIONS,
  });
});

// 2) Activación/validación desde el frontend
app.post("/api/license/activate", (req, res) => {
  const { licenseKey, deviceId } = req.body || {};

  if (!licenseKey || typeof licenseKey !== "string") {
    return res.status(400).json({ valid: false, status: "invalid", reason: "Clave requerida" });
  }

  const normalizedKey = licenseKey.trim().toUpperCase();
  const record = licenses.get(normalizedKey);

  if (!record) {
    return res.status(404).json({ valid: false, status: "invalid", reason: "Llave inválida" });
  }

  if (record.status === "revoked") {
    return res.status(403).json({ valid: false, status: "revoked", reason: "Licencia revocada" });
  }

  if (record.status === "expired" || (record.expiresAt && Date.now() > record.expiresAt)) {
    record.status = "expired";
    return res.status(403).json({ valid: false, status: "expired", reason: "Licencia expirada" });
  }

  const clientId = String(deviceId || "default-device").trim();
  const alreadyRegistered = record.devices.includes(clientId);

  if (!alreadyRegistered) {
    if (record.activations >= record.maxActivations) {
      return res.status(403).json({
        valid: false,
        status: "activation_limit",
        reason: "Límite de activaciones alcanzado",
      });
    }
    record.activations += 1;
    record.devices.push(clientId);
  }

  return res.json({
    valid: true,
    status: "active",
    activationsUsed: record.activations,
    maxActivations: record.maxActivations,
  });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Servidor de licencias activo en http://localhost:${PORT}`);
});