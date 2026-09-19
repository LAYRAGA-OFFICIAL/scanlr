<div align="center">

<img src="static/logo.png" alt="SCANLR Logo" width="180" />

# ⚡ SCANLR ⚡
### **AI-Powered Web Security Scanner**

*Guardian of the Digital Frontier — Scan. Detect. Secure.*

**By LAYRAGA OFFICIAL**

[![Version](https://img.shields.io/badge/version-1.0.0-00d9ff?style=for-the-badge&logoColor=white)](https://github.com/layraga-official/scanlr/releases)
[![Python](https://img.shields.io/badge/Python-3.10+-a855f7?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115-00d97e?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![License](https://img.shields.io/badge/License-MIT-ec4899?style=for-the-badge)](LICENSE)
[![Status](https://img.shields.io/badge/Status-Production%20Ready-brightgreen?style=for-the-badge)]()

---

[📖 Tentang](#-tentang-scanlr) • [✨ Fitur Utama](#-fitur-utama) • [🚀 Instalasi](#-instalasi) • [📚 Cara Pakai](#-cara-pakai) • [⚙️ Konfigurasi](#%EF%B8%8F-konfigurasi-lanjutan) • [❓ FAQ](#-faq) • [🤝 Kontribusi](#-kontribusi)

---

</div>

## 📖 Tentang SCANLR

### Apa itu SCANLR?
**SCANLR** adalah platform **Web Security Scanner** modern berbasis kecerdasan buatan (AI) yang dikembangkan oleh **LAYRAGA OFFICIAL**. Platform ini dirancang untuk memindai website secara otomatis, mengidentifikasi celah keamanan, dan memberikan analisis mendalam serta rekomendasi perbaikan secara terstruktur.

### Siapa yang Cocok Menggunakan SCANLR?

| Pengguna | Kegunaan Utama |
| :--- | :--- |
| 👨‍💻 **Developer** | Memastikan aplikasi/website aman sebelum meluncur ke *production* |
| 🔒 **Security Engineer** | Mengawasi dan mengaudit postur keamanan secara berkala |
| 🏢 **Pemilik Bisnis** | Menjaga perlindungan data sensitif perusahaan dan kustomer |
| 🎓 **Pelajar & Mahasiswa** | Mempelajari mekanisme *web vulnerability* dan *defense strategies* |
| 🔍 **Pentester** | Otomatisasi pengumpulan data awal (*reconnaissance*) |

### Mengapa Memilih SCANLR?

* ⚡ **Ultra Cepat** — Proses pemindaian rampung dalam hitungan detik hingga menit.
* 🎯 **Akurat & Anti False-Positive** — Menggunakan logika validasi respons/konten yang presisi.
* 🤖 **AI-Powered** — Terintegrasi dengan model AI canggih untuk memberikan penjelasan perbaikan (*remediation*).
* 🎨 **Cyberpunk UI** — Antarmuka pengguna bernuansa *dark mode* modern, bersih, dan responsif.
* 🔒 **Tinggi Keamanan** — Enkripsi API Key berbasis Fernet (AES-128-CBC) dan dilengkapi proteksi SSRF.
* 🆓 **100% Gratis & Open Source** — Terbuka di bawah lisensi MIT tanpa biaya tersembunyi.

---

## ✨ Fitur Utama

SCANLR dilengkapi dengan **12+ Modul Pemindaian Khusus** yang berjalan secara simultan:

<details>
<summary><b>1. 📋 Security Headers Check</b></summary>

Memeriksa keberadaan dan validitas HTTP Security Headers standar industri:
* `Content-Security-Policy` (XSS Protection)
* `Strict-Transport-Security` (HSTS Enforcement)
* `X-Frame-Options` (Clickjacking Guard)
* `X-Content-Type-Options` (MIME Sniffing Prevention)
* `Referrer-Policy` & `Permissions-Policy`
</details>

<details>
<summary><b>2. 🔒 SSL/TLS Analysis</b></summary>

Menganalisis konfigurasi enkripsi server:
* Masa berlaku dan penerbit sertifikat SSL
* Identifikasi versi protokol yang rentan (TLS 1.0 / 1.1)
* Deteksi *cipher suite* yang lemah (seperti RC4, 3DES)
</details>

<details>
<summary><b>3. 🔍 Technology Fingerprinting</b></summary>

Mengenali komponen teknologi yang digunakan target:
* **Server**: Nginx, Apache, IIS, Cloudflare
* **Backend**: PHP, Node.js, Python, Ruby, Go
* **Framework**: Laravel, Django, Express, React, Vue, Angular
* **CMS**: WordPress, Joomla, Drupal
</details>

<details>
<summary><b>4. 🌐 Port Scanning</b></summary>

Memindai status port penting yang terekspos:
* Services: `21` (FTP), `22` (SSH), `23` (Telnet), `80` (HTTP), `443` (HTTPS)
* Databases: `3306` (MySQL), `5432` (PostgreSQL), `6379` (Redis), `27017` (MongoDB)
* Management: `3389` (RDP), `445` (SMB)
</details>

<details>
<summary><b>5. 🍪 Cookie Security Audit</b></summary>

Mengevaluasi atribut keamanan pada Cookie:
* Validasi flag `HttpOnly`, `Secure`, dan `SameSite` untuk mencegah serangan CSRF & XSS cookie theft.
</details>

<details>
<summary><b>6. 🔀 CORS Configuration Check</b></summary>

Mendeteksi kesalahan konfigurasi *Cross-Origin Resource Sharing* (CORS) yang berisiko membocorkan data antar-domain.
</details>

<details>
<summary><b>7. 🛠️ HTTP Methods Audit</b></summary>

Menganalisis metode HTTP berbahaya yang aktif (misal: `PUT`, `DELETE`, `TRACE`).
</details>

<details>
<summary><b>8. 📁 Sensitive Files Discovery</b></summary>

Mencari berkas sensitif yang terekspos ke publik (`.env`, `.git/`, `backup.sql`, `config.php.bak`, dll) dengan verifikasi *anti-false positive*.
</details>

<details>
<summary><b>9. 🤖 robots.txt Analysis</b></summary>

Menganalisis jalur sensitif yang dipublikasikan secara tidak sengaja melalui file `robots.txt`.
</details>

<details>
<summary><b>10. 📧 DNS & Email Security</b></summary>

Mengecek record DNS untuk perlindungan email anti-spoofing (`SPF`, `DMARC`, `A`, `TXT`).
</details>

<details>
<summary><b>11. 🛡️ WAF Detection</b></summary>

Identifikasi perlindungan *Web Application Firewall* (Cloudflare, AWS WAF, Sucuri, Akamai, Imperva, dll).
</details>

<details>
<summary><b>12. 💥 Nuclei Vulnerability Scanner (Opsional)</b></summary>

Integrasi pemindaian CVE modern berbasis template dari ProjectDiscovery Nuclei.
</details>

---

### 🤖 Fitur AI Assistant Chat

Dapatkan analisis langsung dari kecerdasan buatan setelah pemindaian selesai:

* 💡 **Pilihan Provider AI Khusus:**
  * 🟢 **Google Gemini** *(Gratis)*
  * 🔴 **Groq / Llama 3** *(Gratis)*
  * 🟡 **DeepSeek** *(Ekonomis)*
  * 🟣 **Anthropic Claude** *(Berbayar)*
  * 🔵 **OpenAI GPT** *(Berbayar)*
  * ⚪ **Custom OpenAI-Compatible API**
* ⚡ **Streaming Response** secara *real-time*.
* 📝 **Markdown & Syntax Highlighting** untuk potongan kode perbaikan (*remediation code*).

---

## 🚀 Instalasi

### 📋 Prasyarat Sistem

| Komponen | Versi Minimum | Cara Cek |
| :--- | :--- | :--- |
| **Python** | 3.10+ | `python --version` |
| **pip** | Terbaru | `pip --version` |
| **Git** | Opsional | `git --version` |

> ⚠️ **Catatan Pengguna Windows:** Centang opsi **"Add Python to PATH"** pada saat proses instalasi Python.

---

### 📥 Langkah-Langkah Instalasi

1. **Clone Repository**
   ```bash
   git clone https://github.com/layraga-official/scanlr.git
   cd scanlr
   ```

2. **Buat Virtual Environment**
   * **Windows (PowerShell):**
     ```powershell
     python -m venv venv
     .\venv\Scripts\Activate.ps1
     ```
     *(Jika terkena restriction error: `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`)*
   * **Linux / macOS:**
     ```bash
     python3 -m venv venv
     source venv/bin/activate
     ```

3. **Install Dependensi**
   ```bash
   pip install -r requirements.txt
   ```

4. **Konfigurasi File `.env`**
   ```bash
   # Linux / macOS
   cp .env.example .env

   # Windows
   copy .env.example .env
   ```

   Generate `SECRET_KEY` baru menggunakan Python:
   ```bash
   python -c "import secrets; print(secrets.token_urlsafe(32))"
   ```
   Buka file `.env` dan masukkan kunci yang telah dibuat:
   ```env
   HOST=0.0.0.0
   PORT=8000
   SECRET_KEY=masukkan-hasil-generate-kunci-di-sini
   DATABASE_URL=sqlite+aiosqlite:///./data/autopentest.db
   ```

5. **Jalankan Aplikasi**
   ```bash
   python run.py
   ```

6. **Akses SCANLR**
   Buka peramban (browser) Anda dan akses:
   `http://localhost:8000`

---

## 📚 Cara Pakai

```
┌────────────────────────┐    ┌────────────────────────┐    ┌────────────────────────┐
│  1. Konfigurasi AI     │───>│  2. Jalankan Scan      │───>│  3. Laporan & AI Chat  │
│  Atur API Key Provider │    │  Input URL Target      │    │  Analisis & Export     │
└────────────────────────┘    └────────────────────────┘    └────────────────────────┘
```

### Langkah 1: Pengaturan Provider AI
1. Akses menu **Pengaturan** (`http://localhost:8000/settings`).
2. Klik **Tambah Provider** dan pilih penyedia AI pilihan Anda (misal: Groq atau Google Gemini untuk akses gratis).
3. Masukkan **API Key** yang valid, simpan, lalu jalankan pengujian koneksi via tombol **Test**.
4. Tandai sebagai **Default Provider**.

### Langkah 2: Memulai Pemindaian
1. Masuk ke halaman **Scan Baru** (`http://localhost:8000/new-scan`).
2. Masukkan URL Target (contoh: `https://example.com`).
3. Pilih Mode Scan:
   * 🟢 **Quick** (~1 menit) — Pemeriksaan dasar & headers.
   * 🟡 **Standard** (~3 menit) — Pemindaian menyeluruh (Direkomendasikan).
   * 🔴 **Deep** (~10 menit) — Pemindaian mendalam termasuk port & modul kompleks.
4. Setujui *Disclaimer* hukum lalu klik **Mulai Pemindaian**.

### Langkah 3: Menganalisis & Mengunduh Hasil
* Navigasi melalui 6 Tab Utama: **Overview**, **Findings**, **Live Logs**, **Teknologi**, **Tool Calls**, dan **AI Chat**.
* Gunakan **AI Chat** untuk bertanya tentang strategi perbaikan.
* Unduh laporan dalam bentuk JSON menggunakan tombol **Export JSON**.

---

## ⚙️ Konfigurasi Lanjutan

### Pemindaian Jaringan Lokal (Local / Private IP Scan)
Secara bawaan, SCANLR mengaktifkan proteksi SSRF untuk melarang pemindaian target `localhost` / `127.0.0.1` / IP Privat. Jika Anda ingin melakukan pengujian pada server lokal:
1. Masuk ke **Pengaturan** -> **Mode Pemindaian**.
2. Aktifkan **Lokal Mode**.

### Integrasi Nuclei (Opsional)
Untuk mengaktifkan modul pemindaian vulnerabilitas berbasis Nuclei:
* **Linux:** `go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest`
* **macOS:** `brew install nuclei`
* **Windows:** Unduh dari [Release Resmi ProjectDiscovery](https://github.com/projectdiscovery/nuclei/releases)
* Lakukan pembaruan template: `nuclei -update-templates`

---

## ❓ FAQ

<details>
<summary><b>1. Apakah SCANLR benar-benar gratis?</b></summary>

Ya, SCANLR 100% gratis dan berlisensi open source (MIT License).
</details>

<details>
<summary><b>2. Apakah legal memindai website milik orang lain?</b></summary>

**TIDAK.** Memindai sistem/website tanpa izin tertulis dari pemilik sah adalah tindakan ilegal yang melanggar hukum (termasuk **UU ITE** di Indonesia dan undang-undang kejahatan siber internasional). Gunakan aplikasi ini **HANYA** pada domain milik sendiri atau domain yang telah memberikan izin resmi/otorisasi formal.
</details>

<details>
<summary><b>3. Di mana API Key dan data hasil scan disimpan?</b></summary>

Semua data tersimpan secara lokal di komputer Anda (`data/autopentest.db`). API Key dienkripsi di tingkat basis data menggunakan enkripsi **Fernet AES-128-CBC**.
</details>

<details>
<summary><b>4. Mengapa muncul pesan error "Target Tidak Diizinkan"?</b></summary>

Ini terjadi karena proteksi SSRF aktif saat Anda mencoba memindai `localhost` atau IP internal. Aktifkan **Lokal Mode** di menu Pengaturan untuk mengizinkannya.
</details>

---

## 🛠️ Troubleshooting

| Permasalahan | Penyebab Umur | Solusi |
| :--- | :--- | :--- |
| `ModuleNotFoundError` | Virtualenv belum aktif / paket belum terpasang | Jalankan `source venv/bin/activate` lalu `pip install -r requirements.txt` |
| `Port 8000 is in use` | Port 8000 sedang digunakan aplikasi lain | Ubah baris `PORT=8001` pada file `.env` |
| PowerShell Execution Error | Kebijakan eksekusi skrip dibatasi | Jalankan `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` |
| AI Chat tidak merespons | API Key invalid / Provider belum diset default | Buka menu Pengaturan, tes ulang API Key, dan pastikan sudah ditandai Bintang (Default) |

---

## 🤝 Kontribusi

Kami sangat menyambut kontribusi dari komunitas! Silakan ikuti langkah berikut:

1. **Fork** repository ini.
2. Buat branch fitur baru (`git checkout -b feature/FiturKeren`).
3. Lakukan **Commit** perubahan Anda (`git commit -m 'feat: Menambahkan fitur X'`).
4. **Push** ke branch (`git push origin feature/FiturKeren`).
5. Buat **Pull Request**.

### Commit Convention Standard:
* `feat:` — Penambahan fitur baru.
* `fix:` — Perbaikan bug.
* `docs:` — Perubahan atau penambahan dokumentasi.
* `style:` — Penataan format kode (tanpa mengubah logika).
* `refactor:` — Restrukturisasi kode.

---

## 📄 Lisensi

Proyek ini dilindungi di bawah lisensi **MIT License** — lihat berkas [LICENSE](LICENSE) untuk rincian selengkapnya.

```text
Copyright (c) 2026 LAYRAGA OFFICIAL
```

---

## 📞 Kontak & Komunitas

* **GitHub**: [@layraga-official](https://github.com/layraga-official)
* **Bug Report**: [Submit Issue](https://github.com/layraga-official/scanlr/issues)
* **Diskusi**: [GitHub Discussions](https://github.com/layraga-official/scanlr/discussions)
* **Email**: `contact@layraga.id`

---

<div align="center">

**Giver of Security, Shield of the Web.**  
Dibuat dengan ❤️ oleh **LAYRAGA OFFICIAL**

⭐ **Suka dengan proyek ini? Jangan lupa berikan Star di GitHub!** ⭐

</div>
