# ScriptGuard CF

Sistem **protect script Lua (Roblox)** berbasis **endpoint API anti-dump** yang berjalan di **Cloudflare Workers** (gratis, tanpa VPS, tanpa server Node.js). Upload sekali, jalan selamanya.

## Fitur

| Fitur | Keterangan |
|---|---|
| Endpoint API gaya Luarmor | `/api/execute`, `/api/validate`, `/api/heartbeat` |
| Key system | Format `SGU-XXXXX-XXXXX`, durasi custom (hari) |
| HWID binding | 1 key = 1 device, bind otomatis saat eksekusi pertama |
| Anti-dump | Payload terenkripsi per-request (stream cipher), nonce sekali pakai, TTL 45 detik, checksum integritas, loader tanpa `writefile` (tidak ada file di disk) |
| Live player | Sesi heartbeat (TTL 65 detik) tampil real-time di panel admin |
| Panel admin | Tampilan modern: dashboard, kelola script, kelola key, live players |
| Rate limit | Per-IP: 60 req/menit umum, 15 eksekusi/menit, 10 login/menit |
| Storage | Cloudflare KV (gratis sampai batas plan) |

## Isi File

| File | Fungsi |
|---|---|
| `worker.js` | Seluruh backend + panel admin (satu file, copy-paste ke Cloudflare) |
| `loader.lua` | Loader untuk pengguna (boleh juga diunduh otomatis dari `/api/loader?key=...`) |
| `wrangler.toml` | Konfigurasi deploy via Wrangler CLI (opsional) |

---

## Cara Deploy (Dashboard — tanpa install apa pun)

### 1. Buat Worker
1. Buka [dash.cloudflare.com](https://dash.cloudflare.com) → **Workers & Pages** → **Create** → **Create Worker**.
2. Beri nama, misalnya `scriptguard` → **Deploy**.
3. Klik **Edit Code** (atau quick edit `</>`).
4. Hapus semua isi default, **paste seluruh isi `worker.js`** → **Deploy**.
5. Catat URL Worker kamu, contoh: `https://scriptguard.nama-kamu.workers.dev`.

### 2. Buat KV Namespace
1. Di dashboard kiri: **Storage & Databases** → **KV** → **Create namespace**.
2. Beri nama, misalnya `scriptguard-db` → **Create**.

### 3. Hubungkan KV ke Worker
1. Buka Worker kamu → **Settings** → **Bindings** → **Add** → **KV**.
2. **Variable name**: wajib persis `KV` (huruf besar).
3. Pilih namespace yang barusan dibuat → **Deploy** ulang worker.

### 4. Setup Panel
1. Buka `https://nama-worker-kamu.workers.dev/` → muncul form **Setup Awal**.
2. Buat password admin (minimal 6 karakter) → login.

### 5. Lindungi Script Kamu
1. Tab **Scripts** → isi nama + paste source script Lua kamu → **Simpan**.
2. Tab **Keys** → pilih script, durasi (hari), jumlah → **Generate**.
3. Bagikan ke pengguna salah satu dari:
   - **Link loader otomatis**: `https://nama-worker-kamu.workers.dev/api/loader?key=SGU-XXXXX-XXXXX` (unduh `loader.lua` yang sudah terisi key & endpoint), atau
   - **File `loader.lua`** → edit bagian atas: `KEY` dan `ENDPOINT`.
4. Pengguna tinggal menjalankan loader di executor. Selesai.

---

## Deploy via Wrangler CLI (opsional)

```bash
npm install -g wrangler
wrangler login
wrangler kv namespace create SCRIPTGUARD
# salin ID yang muncul ke wrangler.toml (bagian id)
wrangler deploy
```

---

## Endpoint API

| Method | Endpoint | Body | Keterangan |
|---|---|---|---|
| GET | `/api/ping` | — | Cek server hidup |
| GET | `/api/loader?key=...` | — | Unduh loader.lua siap pakai |
| POST | `/api/execute` | `{key, hwid}` | Ambil script terenkripsi (nonce sekali pakai) |
| POST | `/api/validate` | `{key}` | Cek status key tanpa eksekusi |
| POST | `/api/heartbeat` | `{key, hwid}` | Menjaga sesi live player (dipanggil loader tiap 30 detik) |
| POST | `/admin/setup` | `{password}` | Setup awal (sekali saja) |
| POST | `/admin/login` | `{password}` | Login admin → token |
| GET/POST | `/admin/scripts` | `{name, content}` | List / tambah / edit script |
| POST | `/admin/scripts/delete` | `{id}` | Hapus script |
| GET/POST | `/admin/keys` | `{script_id, days, count, max_resets}` | List / generate key |
| POST | `/admin/keys/action` | `{key, action}` | `ban` / `unban` / `reset` / `extend` / `delete` |
| GET | `/admin/live` | — | Daftar pemain online |
| GET | `/admin/stats` | — | Statistik ringkas |

## Cara Kerja Anti-Dump

1. **Tanpa file di disk** — loader tidak pernah memakai `writefile`; source hanya hidup di memori dan langsung dibersihkan (`plain = nil` + `collectgarbage`) setelah `loadstring`.
2. **Terenkripsi per-request** — setiap response dienkripsi dengan keystream `xorshift32` yang di-seed dari `hash(key .. nonce)`. Nonce acak baru setiap request → setiap response berbeda.
3. **Nonce sekali pakai** — server menolak nonce yang sudah dipakai → response lama tidak bisa direplay.
4. **TTL 45 detik** — response kedaluwarsa cepat; menumpuk response untuk dibuka nanti percuma.
5. **Checksum** — `djb2` hash konten; jika ada manipulasi bit, loader menolak mengeksekusi.

> Catatan jujur: tidak ada sistem yang 100% anti-dump — pengguna yang sah selalu bisa mencoba hooking `loadstring` di sisi executor. Lapisan ini efektif menutup jalur *casual dump* (save file, salin response HTTP, replay, dan sebagainya) dan memaksa dumper harus melakukan hooking aktif, yang jauh lebih sulit.

## Catatan Batasan

- **KV bersifat eventually consistent** — pembatasan nonce anti-replay berjalan best-effort (propagasi KV biasanya < 60 detik). Untuk skala besar, upgrade ke Durable Objects.
- **Live player** tampil selama ~65 detik sejak heartbeat terakhir (loader mengirim tiap 30 detik).
- **HWID** diambil dari `gethwid()` bila tersedia; fallback ke kombinasi nama executor + UserId.
- Script konten > 25 MB akan kena batas value KV — pecah bila perlu.

## Keamanan Panel

- Password admin di-hash dengan HMAC-SHA256 + secret acak per-instance.
- Token admin berlaku 24 jam, disimpan di KV.
- Ganti password: `POST /admin/password` (atau lewat API dengan token).
