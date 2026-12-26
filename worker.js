// Kampung Netijzen — server login Cloudflare Worker
// Binding KV wajib: WARGA_KV
// Secret wajib: PEPPER (acak panjang), SEED_TOKEN (hanya untuk seed awal, hapus sesudahnya)
// Password TIDAK pernah disimpan polos: PBKDF2-SHA256 + salt unik per warga + pepper server.

const ITERASI = 100000;
const SESI_HARI = 30;
const BATAS_GAGAL = 10;          // per nama+IP per 15 menit
const JENDELA_DETIK = 15 * 60;

// Nama panggilan/username yang diterima -> nama resmi warga
const ALIAS = {
  "muhammad": "Muhammad Khayat Tello",
  "muhammad khayat tello": "Muhammad Khayat Tello",
  "khayat_albuchory3": "Muhammad Khayat Tello",
  "telo": "Telo",
  "serdadu erf": "Serdadu Erf",
  "skyscraper ordinary": "Skyscraper Ordinary",
  "hasan.syah.rony": "Skyscraper Ordinary",
  "ijjad": "Ijjad",
  "pecannx.pe": "Ijjad",
  "cooyy_01": "cooyy_01",
  "bang_coy123": "cooyy_01",
};

const enc = new TextEncoder();

function normalNama(nama) {
  return String(nama || "").trim().replace(/^@+/, "").replace(/\s+/g, " ").toLowerCase();
}
function namaResmi(nama) {
  return ALIAS[normalNama(nama)] || null;
}
function slug(nama) {
  return nama.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
}
function b64(bytes) {
  let s = "";
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s);
}
function dariB64(s) {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function b64url(bytes) {
  return b64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function samaKonstan(a, b) {
  const x = enc.encode(String(a)), y = enc.encode(String(b));
  let beda = x.length ^ y.length;
  for (let i = 0; i < Math.max(x.length, y.length); i++) beda |= (x[i] || 0) ^ (y[i] || 0);
  return beda === 0;
}

async function hashPassword(password, saltBytes, pepper, iterasi = ITERASI) {
  const kunci = await crypto.subtle.importKey(
    "raw", enc.encode(password + "\0" + pepper), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: saltBytes, iterations: iterasi }, kunci, 256);
  return new Uint8Array(bits);
}
async function sha256(teks) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(teks)));
}

function originDiizinkan(origin) {
  if (!origin) return false;
  try {
    const u = new URL(origin);
    if (u.protocol === "https:" && u.hostname === "watisantri3790-spec.github.io") return true;
    if (u.protocol === "https:" && (u.hostname === "muse.ai" || u.hostname.endsWith(".muse.ai"))) return true;
    if (u.protocol === "https:" && u.hostname === "kampung-netijzen.pages.dev") return true;
    if (u.hostname === "localhost" || u.hostname === "127.0.0.1") return true;
  } catch (_) { /* origin tidak valid */ }
  return false;
}
function headerCors(request) {
  const origin = request.headers.get("Origin") || "";
  const h = { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" };
  if (originDiizinkan(origin)) {
    h["Access-Control-Allow-Origin"] = origin;
    h["Vary"] = "Origin";
    h["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS";
    h["Access-Control-Allow-Headers"] = "Content-Type";
    h["Access-Control-Max-Age"] = "86400";
  }
  return h;
}
function jawab(request, status, isi) {
  return new Response(JSON.stringify(isi), { status, headers: headerCors(request) });
}

async function bacaJson(request) {
  try { return await request.json(); } catch (_) { return null; }
}

async function cekRateLimit(env, request, nama) {
  const ip = request.headers.get("CF-Connecting-IP") || "tanpa-ip";
  const kunci = "rl:" + ip + ":" + slug(nama);
  const mentah = await env.WARGA_KV.get(kunci);
  const data = mentah ? JSON.parse(mentah) : { gagal: 0 };
  return { kunci, gagal: data.gagal || 0, terblokir: (data.gagal || 0) >= BATAS_GAGAL };
}
async function catatGagal(env, rl) {
  await env.WARGA_KV.put(rl.kunci, JSON.stringify({ gagal: rl.gagal + 1 }),
    { expirationTtl: JENDELA_DETIK });
}

async function ambilWarga(env, nama) {
  const mentah = await env.WARGA_KV.get("warga:" + slug(nama));
  return mentah ? JSON.parse(mentah) : null;
}
async function passwordCocok(env, warga, password) {
  const hash = await hashPassword(password, dariB64(warga.salt), env.PEPPER, warga.iterasi || ITERASI);
  return samaKonstan(b64(hash), warga.hash);
}
// Tampilan karakter pilihan pemiliknya sendiri (menu Ubah Karakterku):
// warna baju/celana/kulit/rambut/penutup, hijab/peci/topi/tanpa,
// gaya rambut, tinggi. Bukan data rahasia — daftarnya publik supaya
// pengunjung desa lain melihat tampilan yang sama.
const NAMA_WARGA = ["Muhammad Khayat Tello", "Telo", "Serdadu Erf",
  "Skyscraper Ordinary", "Ijjad", "cooyy_01"];
function warnaValid(v) {
  return (typeof v === "string" && /^#[0-9a-fA-F]{6}$/.test(v))
    ? v.toLowerCase() : null;
}
function validasiKarakter(k) {
  if (!k || typeof k !== "object") return null;
  const tinggi = Number(k.tinggi);
  const hasil = {
    baju: warnaValid(k.baju), celana: warnaValid(k.celana),
    kulit: warnaValid(k.kulit), rambut: warnaValid(k.rambut),
    tutupWarna: warnaValid(k.tutupWarna),
    tutup: ["tanpa", "hijab", "peci", "topi"].includes(k.tutup) ? k.tutup : null,
    gaya: ["pendek", "panjang", "sanggul", "botak"].includes(k.gaya) ? k.gaya : null,
    tinggi: Number.isFinite(tinggi)
      ? Math.round(Math.max(0.85, Math.min(1.18, tinggi)) * 100) / 100 : null,
  };
  return Object.values(hasil).every((v) => v !== null) ? hasil : null;
}
async function namaDariToken(env, token) {
  if (typeof token !== "string" || !token) return null;
  const mentah = await env.WARGA_KV.get("sesi:" + b64url(await sha256(token)));
  if (!mentah) return null;
  const sesi = JSON.parse(mentah);
  if (Date.now() > sesi.kedaluwarsa) return null;
  return namaResmi(sesi.nama);
}

async function buatSesi(env, nama) {
  const token = b64url(crypto.getRandomValues(new Uint8Array(32)));
  const kunci = "sesi:" + b64url(await sha256(token));
  const kedaluwarsa = Date.now() + SESI_HARI * 24 * 3600 * 1000;
  await env.WARGA_KV.put(kunci, JSON.stringify({ nama, kedaluwarsa }),
    { expirationTtl: SESI_HARI * 24 * 3600 });
  return { token, kedaluwarsa: new Date(kedaluwarsa).toISOString() };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const jalur = url.pathname.replace(/\/+$/, "") || "/";

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: headerCors(request) });
    }
    if (!env.WARGA_KV || !env.PEPPER) {
      return jawab(request, 500, { ok: false, pesan: "Server belum lengkap: binding WARGA_KV / secret PEPPER belum dipasang." });
    }
    if (jalur === "/sehat" && request.method === "GET") {
      return jawab(request, 200, { ok: true, layanan: "login-kampung-netijzen", waktu: new Date().toISOString() });
    }

    // Seed awal satu warga per panggilan (script seed.mjs). Dilindungi SEED_TOKEN.
    // Warga yang sudah ada dilewati, supaya password yang sudah diganti tidak tertimpa.
    if (jalur === "/seed" && request.method === "POST") {
      if (!env.SEED_TOKEN) return jawab(request, 404, { ok: false, pesan: "Seed sudah ditutup." });
      if (!samaKonstan(request.headers.get("X-Seed-Token") || "", env.SEED_TOKEN)) {
        return jawab(request, 403, { ok: false, pesan: "Token seed salah." });
      }
      const isi = await bacaJson(request);
      const nama = isi && namaResmi(isi.nama);
      if (!nama || typeof isi.password !== "string" || isi.password.length < 6) {
        return jawab(request, 400, { ok: false, pesan: "Nama/password seed tidak valid." });
      }
      if (await ambilWarga(env, nama)) {
        return jawab(request, 200, { ok: true, nama, status: "dilewati-sudah-ada" });
      }
      const salt = crypto.getRandomValues(new Uint8Array(16));
      const hash = await hashPassword(isi.password, salt, env.PEPPER);
      await env.WARGA_KV.put("warga:" + slug(nama), JSON.stringify({
        nama, salt: b64(salt), hash: b64(hash), iterasi: ITERASI,
        dibuat: new Date().toISOString(), diubah: null,
      }));
      return jawab(request, 201, { ok: true, nama, status: "terdaftar" });
    }

    if (jalur === "/login" && request.method === "POST") {
      const isi = await bacaJson(request);
      const nama = isi && namaResmi(isi.nama);
      const password = isi && typeof isi.password === "string" ? isi.password : "";
      if (!nama || !password) {
        return jawab(request, 401, { ok: false, pesan: "Nama user atau password salah." });
      }
      const rl = await cekRateLimit(env, request, nama);
      if (rl.terblokir) {
        return jawab(request, 429, { ok: false, pesan: "Terlalu banyak percobaan. Coba lagi 15 menit lagi." });
      }
      const warga = await ambilWarga(env, nama);
      let cocok = false;
      if (warga) {
        cocok = await passwordCocok(env, warga, password);
      } else {
        // Hash dummy supaya waktu jawab mirip walau warga belum terdaftar.
        await hashPassword(password, new Uint8Array(16), env.PEPPER);
      }
      if (!cocok) {
        await catatGagal(env, rl);
        return jawab(request, 401, { ok: false, pesan: "Nama user atau password salah." });
      }
      await env.WARGA_KV.delete(rl.kunci);
      const sesi = await buatSesi(env, nama);
      return jawab(request, 200, { ok: true, nama, token: sesi.token, kedaluwarsa: sesi.kedaluwarsa });
    }

    if (jalur === "/ganti-password" && request.method === "POST") {
      const isi = await bacaJson(request);
      let nama = isi && namaResmi(isi.nama);
      if (!nama && isi && typeof isi.token === "string" && isi.token) {
        const mentahSesi = await env.WARGA_KV.get("sesi:" + b64url(await sha256(isi.token)));
        if (mentahSesi) {
          const sesiLama = JSON.parse(mentahSesi);
          if (Date.now() <= sesiLama.kedaluwarsa) nama = namaResmi(sesiLama.nama);
        }
      }
      const lama = isi && typeof isi.passwordLama === "string" ? isi.passwordLama : "";
      const baru = isi && typeof isi.passwordBaru === "string" ? isi.passwordBaru : "";
      if (!nama || !lama) {
        return jawab(request, 401, { ok: false, pesan: "Nama user atau password salah." });
      }
      if (baru.length < 6 || baru.length > 128) {
        return jawab(request, 400, { ok: false, pesan: "Password baru minimal 6 karakter." });
      }
      const rl = await cekRateLimit(env, request, nama);
      if (rl.terblokir) {
        return jawab(request, 429, { ok: false, pesan: "Terlalu banyak percobaan. Coba lagi 15 menit lagi." });
      }
      const warga = await ambilWarga(env, nama);
      if (!warga || !(await passwordCocok(env, warga, lama))) {
        await catatGagal(env, rl);
        return jawab(request, 401, { ok: false, pesan: "Nama user atau password salah." });
      }
      const salt = crypto.getRandomValues(new Uint8Array(16));
      const hash = await hashPassword(baru, salt, env.PEPPER);
      warga.salt = b64(salt);
      warga.hash = b64(hash);
      warga.iterasi = ITERASI;
      warga.diubah = new Date().toISOString();
      await env.WARGA_KV.put("warga:" + slug(nama), JSON.stringify(warga));
      await env.WARGA_KV.delete(rl.kunci);
      const sesi = await buatSesi(env, nama);
      return jawab(request, 200, {
        ok: true, nama, token: sesi.token, kedaluwarsa: sesi.kedaluwarsa,
        pesan: "Password diganti dan berlaku di semua perangkat.",
      });
    }

    if (jalur === "/cek-sesi" && request.method === "POST") {
      const isi = await bacaJson(request);
      const token = isi && typeof isi.token === "string" ? isi.token : "";
      if (!token) return jawab(request, 401, { ok: false, pesan: "Sesi tidak valid." });
      const mentah = await env.WARGA_KV.get("sesi:" + b64url(await sha256(token)));
      if (!mentah) return jawab(request, 401, { ok: false, pesan: "Sesi tidak valid atau kedaluwarsa." });
      const sesi = JSON.parse(mentah);
      if (Date.now() > sesi.kedaluwarsa) {
        return jawab(request, 401, { ok: false, pesan: "Sesi kedaluwarsa, login lagi ya." });
      }
      return jawab(request, 200, { ok: true, nama: sesi.nama, kedaluwarsa: new Date(sesi.kedaluwarsa).toISOString() });
    }

    // Daftar tampilan karakter semua warga (publik, tanpa data rahasia).
    if (jalur === "/karakter-semua" && request.method === "GET") {
      const karakter = {};
      for (const nama of NAMA_WARGA) {
        const warga = await ambilWarga(env, nama);
        if (warga && warga.karakter) karakter[nama] = warga.karakter;
      }
      return jawab(request, 200, { ok: true, karakter });
    }

    // Simpan tampilan karakter ke akun pemilik sesi.
    if (jalur === "/simpan-karakter" && request.method === "POST") {
      const isi = await bacaJson(request);
      const nama = isi && await namaDariToken(env, isi.token);
      if (!nama) {
        return jawab(request, 401, { ok: false, pesan: "Sesi tidak valid atau kedaluwarsa." });
      }
      const karakter = validasiKarakter(isi.karakter);
      if (!karakter) {
        return jawab(request, 400, { ok: false, pesan: "Tampilan karakter tidak valid." });
      }
      const warga = await ambilWarga(env, nama);
      if (!warga) {
        return jawab(request, 404, { ok: false, pesan: "Warga tidak ditemukan." });
      }
      warga.karakter = karakter;
      warga.karakterDiubah = new Date().toISOString();
      await env.WARGA_KV.put("warga:" + slug(nama), JSON.stringify(warga));
      return jawab(request, 200, {
        ok: true, nama, karakter,
        pesan: "Tampilan karakter tersimpan di akunmu.",
      });
    }

    return jawab(request, 404, { ok: false, pesan: "Jalur tidak ditemukan." });
  },
};
