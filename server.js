import crypto from "crypto";
import cors from "cors";
import express from "express";
import pg from "pg";

const { Pool } = pg;

const app = express();
const PORT = process.env.PORT || 3000;
const WEBHOOK_SECRET = process.env.WEBHOOK_SECRET;
const DATABASE_URL = process.env.DATABASE_URL;

if (!DATABASE_URL) {
  console.error("Falta la variable de entorno DATABASE_URL");
  process.exit(1);
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: { rejectUnauthorized: false },
});

app.use(cors());
app.use(express.json());

function generateLicenseKey() {
  const bytes = crypto.randomBytes(6).toString("hex").toUpperCase();
  return `DCA-${bytes.slice(0, 4)}-${bytes.slice(4, 8)}-${bytes.slice(8, 12)}`;
}

app.get("/health", async (_req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({ ok: true, database: "connected" });
  } catch (err) {
    console.error("Error de conexión a PostgreSQL:", err);
    res.status(500).json({ ok: false, database: "error" });
  }
});

// Generar o recuperar licencia desde webhook / compra aprobada
app.post("/api/webhooks/purchase", async (req, res) => {
  const secret = req.headers["x-webhook-secret"];
  if (!WEBHOOK_SECRET || secret !== WEBHOOK_SECRET) {
    return res.status(401).json({ error: "No autorizado" });
  }

  const { orderId, status = "approved", maxDevices = 2 } = req.body || {};
  if (!orderId || typeof orderId !== "string") {
    return res.status(400).json({ error: "orderId es requerido" });
  }

  if (String(status).toLowerCase() !== "approved") {
    return res.status(200).json({ ignored: true, reason: "Estado no aprobado" });
  }

  const cleanOrderId = orderId.trim();

  try {
    const existing = await pool.query(
      "SELECT license_key, order_id, status, max_devices, created_at FROM public.licenses WHERE order_id = $1",
      [cleanOrderId]
    );

    if (existing.rows.length > 0) {
      const row = existing.rows[0];
      return res.json({
        ok: true,
        alreadyExists: true,
        licenseKey: row.license_key,
        orderId: row.order_id,
        status: row.status,
      });
    }

    const newKey = generateLicenseKey();
    const inserted = await pool.query(
      `INSERT INTO public.licenses (license_key, order_id, status, device_ids, max_devices)
       VALUES ($1, $2, 'active', '[]'::jsonb, $3)
       RETURNING license_key, order_id, status, max_devices, created_at`,
      [newKey, cleanOrderId, Number(maxDevices) || 2]
    );

    const row = inserted.rows[0];
    return res.status(201).json({
      ok: true,
      alreadyExists: false,
      licenseKey: row.license_key,
      orderId: row.order_id,
      status: row.status,
    });
  } catch (err) {
    console.error("Error al guardar licencia en Supabase:", err);
    return res.status(500).json({ error: "Error interno al generar licencia" });
  }
});

// Validar y activar licencia desde el frontend
app.post("/api/license/activate", async (req, res) => {
  const { licenseKey, deviceId } = req.body || {};
  if (!licenseKey || typeof licenseKey !== "string") {
    return res.status(400).json({ valid: false, status: "invalid", reason: "Llave requerida" });
  }

  const cleanKey = licenseKey.trim().toUpperCase();
  const cleanDevice = typeof deviceId === "string" && deviceId.trim() ? deviceId.trim() : "default-device";

  try {
    const result = await pool.query(
      `SELECT id, license_key, status, device_ids, max_devices
       FROM public.licenses
       WHERE license_key = $1`,
      [cleanKey]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({ valid: false, status: "invalid", reason: "Llave no encontrada" });
    }

    const row = result.rows[0];
    if (row.status === "revoked") {
      return res.status(403).json({ valid: false, status: "revoked", reason: "Licencia revocada" });
    }
    if (row.status === "expired") {
      return res.status(403).json({ valid: false, status: "expired", reason: "Licencia expirada" });
    }

    const devices = Array.isArray(row.device_ids) ? row.device_ids : [];
    const maxDevices = Number(row.max_devices) || 2;

    if (!devices.includes(cleanDevice)) {
      if (devices.length >= maxDevices) {
        return res.status(403).json({
          valid: false,
          status: "activation_limit",
          reason: "Límite de activaciones alcanzado",
        });
      }
      devices.push(cleanDevice);
      await pool.query(
        "UPDATE public.licenses SET device_ids = $1::jsonb WHERE id = $2",
        [JSON.stringify(devices), row.id]
      );
    }

    return res.json({
      valid: true,
      status: "active",
      activationsUsed: devices.length,
      maxDevices,
    });
  } catch (err) {
    console.error("Error al validar licencia:", err);
    return res.status(500).json({ valid: false, status: "network_error", reason: "Error de base de datos" });
  }
});

app.listen(PORT, () => {
  console.log(`Servidor de licencias escuchando en el puerto ${PORT}`);
});
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Servidor de licencias activo en http://localhost:${PORT}`);
});
