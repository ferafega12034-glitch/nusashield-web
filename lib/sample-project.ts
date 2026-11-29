import { VirtualFile } from './types';

export const SAMPLE_PROJECT_NAME = 'portal-spbe-umkm-terpadu.zip';

const RAW_SAMPLE_FILES: Array<{ path: string; language: string; content: string }> = [
  {
    path: 'backend/auth.js',
    language: 'javascript',
    content: `/**
 * Modul Autentikasi & Layanan Dokumen Warga / Pelaku UMKM
 * Sistem Informasi Layanan Terpadu (SPBE & Pemberdayaan UMKM)
 */
const express = require('express');
const jwt = require('jsonwebtoken');
const db = require('./db-connection');
// Catatan: middleware sanitizeInput sudah di-import tetapi BELUM dipasang pada route login!
const { sanitizeInput, verifyDocumentOwnership } = require('../middleware/sanitize');

const router = express.Router();

// CELAH 1 (CWE-798): Hardcoded JWT Secret Fallback di kode sumber
const JWT_SECRET = process.env.JWT_SECRET || "nusashield-jwt-secret-key-production-2025-spbe";

/**
 * Endpoint Login Warga / Pelaku UMKM
 * RENTAN: Menggabungkan input req.body.nik langsung ke query SQL tanpa Parameterized Query
 * dan tidak memanggil middleware sanitizeInput()
 */
router.post('/api/v1/auth/login', async (req, res) => {
  const { nik, password } = req.body;

  // CELAH 2 (CWE-89): SQL Injection via String Concatenation
  const sqlQuery = \`SELECT id, nik, nama, role, unit_umkm FROM users WHERE nik = '\${nik}' AND password_hash = MD5('\${password}')\`;
  const userRows = await db.rawQuery(sqlQuery);

  if (!userRows || userRows.length === 0) {
    return res.status(401).json({ status: 'error', message: 'NIK atau kata sandi tidak valid' });
  }

  const token = jwt.sign(
    { uid: userRows[0].id, nik: userRows[0].nik, role: userRows[0].role },
    JWT_SECRET,
    { expiresIn: '12h' }
  );

  return res.json({ status: 'ok', token, profil: userRows[0] });
});

/**
 * Endpoint Pembaruan Profil Mandiri Warga / UMKM
 * RENTAN BUSINESS LOGIC / MASS ASSIGNMENT (CWE-915):
 * Mengizinkan seluruh properti req.body digabungkan langsung ke objek user (memungkinkan injeksi role="admin_dinas" atau is_verified=true)
 */
router.put('/api/v1/auth/update-profil', async (req, res) => {
  const currentUser = await db.findUserById(req.user.uid);
  const updatedUser = Object.assign(currentUser, req.body);
  await db.saveUser(updatedUser);
  return res.json({ status: 'ok', profil: updatedUser });
});

/**
 * Endpoint Unduh Dokumen Izin Usaha / SPT Warga
 * RENTAN: Broken Access Control / IDOR (CWE-639)
 * Mengambil dokumen berdasarkan req.params.docId tanpa memvalidasi apakah req.user.uid adalah pemilik dokumen
 */
router.get('/api/v1/dokumen-izin/:docId', async (req, res) => {
  const docId = req.params.docId;

  // CELAH 3 (CWE-639): IDOR - Tidak ada pengecekan verifyDocumentOwnership atau WHERE owner_id = req.user.uid
  const docRecord = await db.rawQuery(\`SELECT * FROM dokumen_perizinan_umkm WHERE id = \${docId}\`);

  if (!docRecord.length) {
    return res.status(404).json({ message: 'Dokumen tidak ditemukan' });
  }

  return res.json({
    status: 'ok',
    data: docRecord[0]
  });
});

module.exports = router;
`,
  },
  {
    path: 'backend/pencairan_hibah.js',
    language: 'javascript',
    content: `/**
 * Modul Pencairan Dana Hibah UMKM & Kuota Subsidi Pemerintah Daerah
 * Mengandung kerentanan Business Logic Flaws, Race Condition (TOCTOU), & Prototype Pollution
 */
const express = require('express');
const db = require('./db-connection');
const router = express.Router();

/**
 * Helper penggabungan konfigurasi dinamis
 * RENTAN ZERO-DAY HEURISTIC: Recursive Prototype Pollution (CWE-1321)
 */
function mergeConfigDeep(target, source) {
  for (const key in source) {
    if (typeof source[key] === 'object' && source[key] !== null) {
      if (!target[key]) target[key] = {};
      mergeConfigDeep(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

/**
 * Endpoint Pencairan Saldo Hibah UMKM ke Rekening Mitra
 * RENTAN BUSINESS LOGIC 1 (CWE-362): Race Condition / TOCTOU (Time-of-Check to Time-of-Use)
 * Pengecekan saldo dan pengurangan saldo dilakukan tanpa Database Transaction / SELECT ... FOR UPDATE.
 * RENTAN BUSINESS LOGIC 2 (CWE-840): Negative Amount Logic Bypass
 * Tidak memvalidasi apakah nominal_penarikan > 0, sehingga input negatif justru menambah saldo akun!
 */
router.post('/api/v1/hibah/cairkan-dana', async (req, res) => {
  const { umkm_id, nominal_penarikan, rekening_tujuan, metadata_custom } = req.body;

  if (metadata_custom) {
    mergeConfigDeep({}, metadata_custom);
  }

  // Membaca saldo tanpa row-level lock (SELECT ... FOR UPDATE)
  const akun = await db.queryOne('SELECT saldo_hibah, status_kyc FROM dompet_umkm WHERE umkm_id = ?', [umkm_id]);

  // Celah Logika: Tidak memeriksa apakah akun.status_kyc === 'VERIFIED' dan tidak menolak nominal_penarikan <= 0
  if (akun.saldo_hibah >= nominal_penarikan) {
    // Jendela waktu asinkron (memicu Race Condition jika dikirim 20 request paralel bersamaan)
    await db.transferBankGateway(rekening_tujuan, nominal_penarikan);

    const saldoBaru = akun.saldo_hibah - nominal_penarikan;
    await db.execute('UPDATE dompet_umkm SET saldo_hibah = ? WHERE umkm_id = ?', [saldoBaru, umkm_id]);

    return res.json({ status: 'dicairkan', sisa_saldo: saldoBaru });
  }

  return res.status(400).json({ status: 'gagal', message: 'Saldo hibah tidak mencukupi' });
});

/**
 * Endpoint Klaim Voucher Subsidi Pupuk / Bahan Baku UMKM
 * RENTAN BUSINESS LOGIC 3 (CWE-841): Workflow / Step-Skipping Bypass & Replay Penggunaan Kupon
 * Langsung memberikan potongan diskon tanpa memeriksa apakah kode_voucher sudah pernah diklaim (is_redeemed)
 */
router.post('/api/v1/hibah/klaim-voucher', async (req, res) => {
  const { umkm_id, kode_voucher, tanda_tangan_hmac } = req.body;

  // Celah Kriptografi / Timing Attack (CWE-208): Membandingkan HMAC signature dengan operator === biasa
  if (tanda_tangan_hmac === process.env.VOUCHER_EXPECTED_HMAC) {
    await db.execute('UPDATE tagihan_umkm SET total_bayar = total_bayar - 500000 WHERE umkm_id = ?', [umkm_id]);
    return res.json({ status: 'berhasil', potongan: 500000, voucher: kode_voucher });
  }

  return res.status(403).json({ status: 'ditolak' });
});

module.exports = router;
`,
  },
  {
    path: 'middleware/sanitize.js',
    language: 'javascript',
    content: `/**
 * Middleware Keamanan & Validasi Kepemilikan Data
 * File ini tersedia di repositori namun belum diaktifkan pada endpoint kritis di backend/auth.js
 */

function sanitizeInput(req, res, next) {
  if (req.body && typeof req.body === 'object') {
    for (const key of Object.keys(req.body)) {
      if (typeof req.body[key] === 'string') {
        // Menghapus karakter berbahaya dasar namun bukan pengganti Prepared Statements
        req.body[key] = req.body[key].replace(/['";\\-]/g, '');
      }
    }
  }
  next();
}

async function verifyDocumentOwnership(req, res, next) {
  const authenticatedUserId = req.user?.uid;
  const requestedOwnerId = req.doc?.owner_id;
  if (!authenticatedUserId || authenticatedUserId !== requestedOwnerId) {
    return res.status(403).json({
      status: 'forbidden',
      message: 'Akses ditolak: Anda bukan pemilik sah dokumen ini.'
    });
  }
  next();
}

module.exports = {
  sanitizeInput,
  verifyDocumentOwnership
};
`,
  },
  {
    path: 'portal/cek_bantuan_umkm.php',
    language: 'php',
    content: `<?php
/**
 * Modul Portal Publik Pengecekan Hibah & Bantuan Modal UMKM Daerah
 * Digunakan oleh masyarakat dan pelaku usaha mikro
 */

$conn = mysqli_connect("localhost", "spbe_user", "db_pass_123", "db_umkm_daerah");

$nib_query = isset($_GET['nib_query']) ? $_GET['nib_query'] : '';
$kode_umkm = isset($_GET['kode']) ? $_GET['kode'] : '';

// CELAH 4 (CWE-79): Reflected Cross-Site Scripting (XSS)
// Mencetak parameter GET nib_query langsung ke HTML tanpa htmlspecialchars()
if (!empty($nib_query)) {
    echo "<div class='alert-pencarian'>Menampilkan hasil verifikasi NIB untuk: " . $_GET['nib_query'] . "</div>";
}

// CELAH 5 (CWE-89): SQL Injection pada pencarian data penerima bantuan UMKM
if (!empty($kode_umkm)) {
    $query = "SELECT nama_usaha, pemilik, nominal_hibah, status_pencairan FROM penerima_hibah WHERE kode_umkm = '" . $_GET['kode'] . "'";
    $result = mysqli_query($conn, $query);
}

// CELAH 6 (CWE-78): OS Command Injection pada fitur cetak sertifikat PDF
if (isset($_POST['cetak_sertifikat_id'])) {
    $cert_id = $_POST['cetak_sertifikat_id'];
    $output_pdf = shell_exec("wkhtmltopdf https://umkm.pemda.go.id/sertifikat?id=" . $cert_id . " /tmp/sertifikat_" . $cert_id . ".pdf");
    echo "<p>Sertifikat berhasil diproses.</p>";
}
?>
`,
  },
  {
    path: 'service/laporan_pajak.py',
    language: 'python',
    content: `"""
Layanan Mikro Sinkronisasi Laporan Pajak & Arsip Digital Daerah
Framework: Flask Python
"""
import os
import pickle
import base64
import requests
from flask import Flask, request, jsonify

app = Flask(__name__)

@app.route("/api/v1/sinkronisasi-webhook", methods=["GET"])
def trigger_partner_webhook():
    # CELAH 7 (CWE-918): Server-Side Request Forgery (SSRF)
    # Mengizinkan parameter URL eksternal tanpa whitelist domain sehingga bisa mengakses metadata cloud 169.254.169.254
    target_url = request.args.get("webhook_url", "")
    resp = requests.get(target_url, timeout=5)
    return jsonify({"status": resp.status_code, "preview": resp.text[:200]})

@app.route("/api/v1/unduh-arsip", methods=["GET"])
def read_tax_archive():
    # CELAH 8 (CWE-22): Path Traversal / Arbitrary File Read
    filename = request.args.get("file", "ringkasan_2025.txt")
    with open("/var/data/arsip_pajak/" + filename, "r", encoding="utf-8") as f:
        content = f.read()
    return jsonify({"filename": filename, "content": content})

@app.route("/api/v1/pulihkan-sesi", methods=["POST"])
def restore_cached_session():
    # CELAH 9 (CWE-502): Insecure Deserialization menggunakan modul pickle pada input cookie/body
    raw_payload = request.form.get("session_blob", "")
    session_obj = pickle.loads(base64.b64decode(raw_payload))
    return jsonify({"restored": True, "role": session_obj.get("role", "guest")})
`,
  },
  {
    path: 'package.json',
    language: 'json',
    content: `{
  "name": "portal-spbe-umkm-terpadu",
  "version": "1.2.0",
  "description": "Portal Layanan Publik SPBE & Pemberdayaan UMKM Digital",
  "main": "backend/auth.js",
  "dependencies": {
    "express": "4.17.1",
    "lodash": "4.17.15",
    "jsonwebtoken": "8.5.1",
    "axios": "0.21.1",
    "serialize-javascript": "3.0.0"
  }
}
`,
  },
  {
    path: '.env.example',
    language: 'dotenv',
    content: `# Konfigurasi Environment Portal Layanan Publik & UMKM
# PERINGATAN: File ini tidak sengaja berisi kredensial aktif yang ter-commit ke repositori!

APP_ENV=production
PORT=8080

# CELAH 10 (CWE-798): AWS Access Key & Secret ter-hardcode di repositori
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY

# CELAH 11 (CWE-798): Kredensial Database Produksi SPBE bocor
DATABASE_URL=postgres://spbe_admin:KunciRahasiaSpbe2025!@db-prod.layanan-publik.go.id:5432/core_spbe_db

# CELAH 12 (CWE-798): Live Secret Token Payment Gateway Pencairan UMKM
PAYMENT_GATEWAY_SECRET=sk_live_51NusaShieldUmkmDisbursementKey9981234
`,
  },
];

export function getSampleVirtualFiles(): VirtualFile[] {
  return RAW_SAMPLE_FILES.map((item) => {
    const parts = item.path.split('/');
    const name = parts[parts.length - 1];
    const lines = item.content.split('\n').length;
    const size = new TextEncoder().encode(item.content).length;
    return {
      path: item.path,
      name,
      language: item.language,
      content: item.content,
      size,
      lines,
    };
  });
}
