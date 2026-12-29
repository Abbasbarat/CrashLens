# CrashLens (کرش‌لنز) — v1.7.0

عیب‌یاب و پایشگر **محلی**، ایمن و دوزبانه (**فارسی RTL / انگلیسی LTR**) برای تشخیص ریشه کرش، فریز، صفحه‌آبی، وضعیت دیسک، درایورها و مشکلات اینترنت در ویندوز ۱۰/۱۱.

A **local-first, safe, bilingual (Persian RTL / English LTR)** Windows 10/11 desktop utility for crash root-cause diagnostics, disk SMART monitoring, driver auditing, Iran & global internet troubleshooting, and safe RAM/disk relief — with **zero kernel drivers**, **zero telemetry**, and **explicit user consent** before any repair.

## دانلود مستقیم (بدون فایل ZIP) / Direct Download (No ZIP)

| نسخه / Edition | فایل / File | کاربرد / Description | لینک مستقیم / Download |
|---|---|---|---|
| **نصاب ویندوز (Installer — پیشنهادی)** | `CrashLens-Setup.exe` | نصب‌کننده تک‌فایل (شامل برنامه + سرویس پس‌زمینه) | **[دانلود CrashLens-Setup.exe](https://github.com/Abbasbarat/CrashLens/releases/latest/download/CrashLens-Setup.exe)** |
| **نسخه پرتابل (Portable)** | `CrashLens-Portable.exe` | تک‌فایل اجرایی بدون نیاز به نصب | **[دانلود CrashLens-Portable.exe](https://github.com/Abbasbarat/CrashLens/releases/latest/download/CrashLens-Portable.exe)** |

> **نکته:** نیازی به دانلود فایل‌های `Source code (zip)` یا `Source code (tar.gz)` نیست (GitHub این دو گزینه را همیشه خودکار پایین هر Release نمایش می‌دهد). فقط یکی از دو فایل `.exe` بالا را دانلود و اجرا کنید.
> تمام نسخه‌ها: <https://github.com/Abbasbarat/CrashLens/releases/latest>

---

## امکانات کلیدی / Key Features

- **Home & Live Monitor (`پایش زنده و لاگ‌ها`)**: پایش لحظه‌ای CPU/RAM/Disk/GPU با نرخ ۱ ثانیه و شنود زنده رویدادهای `System` / `Application` / `WER` با فیلتر خطا و جستجو.
- **Incidents & Timeline (`حوادث و خط زمانی`)**: همبستگی خودکار `Event Viewer`، فایل‌های `Minidump` (`PAGEDU64`/`PAGEDUMP`/`MDMP`)، Flight Recorder، آپدیت‌های ویندوز و دستیار تعمیرات امن با یادگیری محلی.
- **Disk Health (`سلامت دیسک‌ها`)**: خواندن SMART بومی برای NVMe/SATA، وضعیت پارتیشن‌ها، پویش فایل‌های بزرگ کاربر و انتقال امن به سطل زباله (قابل بازیابی).
- **Hardware & Sensors (`سخت‌افزار و سنسورها`)**: فقط APIهای رسمی ویندوز و NVML/AMD (بدون درایور کرنل جانبی؛ ایمن در برابر آنتی‌ویروس و Anti-Cheat).
- **Drivers & Updates (`درایورها و آپدیت‌ها`)**: تشخیص درایورهای خطادار (`ConfigManagerErrorCode`)، نصب‌نشده (`Code 28`)، بدون امضا و مرتبط با کرش همراه با راهنمای گام‌به‌گام ایمن (Code 10/22/28/31/39/43) بدون غیرفعال‌سازی امضای درایور.
- **Internet & Iran DNS Doctor (`اینترنت و شبکه`)**: دیاگرام مسیر شبکه، تست دسترسی سایت‌های ایران و بین‌الملل، بنچمارک DNSهای ایرانی و جهانی، کشف MTU، `tracert` سریع و Undo تنظیمات شبکه.
- **Performance & Boot (`عملکرد و بوت`)**: نمایش برنامه‌های استارتاپ، رویدادهای شبکه/DNS، نرخ تطبیقی Flight Recorder و ابزارهای ایمن آزادسازی RAM / پاک‌سازی فایل‌های موقت.
- **Check for Update (`بررسی آپدیت` در تنظیمات)**: فقط با کلیک کاربر به `api.github.com` متصل می‌شود (بدون بررسی خودکار در زمان اجرا، بدون دانلود یا اجرای خودکار فایل؛ فقط باز کردن لینک تأییدشده `https://github.com/Abbasbarat/CrashLens/` در مرورگر).

## امنیت و حریم خصوصی / Privacy & Safety

- **No kernel drivers**, **no third-party driver packs**, **no registry cleaners**, **no Driver Signature Enforcement bypass**.
- Every external Windows command uses `CREATE_NO_WINDOW (0x0800_0000)` so zero console windows flash.
- Strict CSP (`default-src 'self'`) in `apps/desktop/src-tauri/tauri.conf.json`.
- Built-in redaction (`crates/redaction`) masks usernames, hostnames, local IPs, and personal paths in exported reports by default.
- Local SQLite (`WAL`) history with configurable retention (`Settings`).
- **Click-only update checks & clear network scope**: CrashLens collects zero telemetry and never downloads or runs installers automatically. Update checks run only when you click **Check for Update** in Settings; the **Internet & Network** doctor performs read-only connectivity/IP/DNS probes when active.

## معماری مخزن / Architecture

- `crates/core-domain`: Shared OS-independent data models
- `crates/platform-api`: Abstract collector traits
- `crates/platform-windows`: Read-only Windows CIM/Event Log/NVML/telemetry collectors
- `crates/dump-parser`: Pure-Rust `PAGEDU64` / `PAGEDUMP` / `MDMP` parser
- `crates/rules-engine`: Offline correlation & health scoring (`rules/*.json`)
- `crates/disk-doctor`: Storage SMART health & large-file scanner
- `crates/network-doctor`: Network diagnostics, Iran/global DNS catalog & MTU discovery
- `crates/remediation`: Safe, opt-in repairs, RAM relief, disk cleanup & toolbox
- `crates/redaction`: Export privacy redaction
- `crates/storage`: Local SQLite (`WAL`) persistence
- `crates/ipc` & `crates/service`: Named-pipe IPC & `crashlens-svc` background monitor
- `apps/desktop`: Tauri v2 + React/TypeScript UI (`src-tauri/src/updater.rs` for click-only GitHub Release checks)
- `installer/`: Clean Windows Service install/uninstall PowerShell scripts

## ساخت و تست / Build & Test

پیش‌نیازها: **Rust (`rustup`)**، **Visual Studio C++ Build Tools (VCTools)** و **Node.js / npm**.

```powershell
# 1. Run workspace Rust unit tests
cargo test --workspace --offline

# 2. Run Tauri shell unit tests (includes updater tests)
cd apps\desktop\src-tauri
cargo test --offline

# 3. Build frontend (TypeScript check + Vite)
cd ..\..\..
npm --prefix apps\desktop run build

# 4. Build background service & Tauri NSIS installer
cargo build --release --bin crashlens-svc --offline
mkdir apps\desktop\src-tauri\binaries -Force
copy target\release\crashlens-svc.exe apps\desktop\src-tauri\binaries\crashlens-svc-x86_64-pc-windows-msvc.exe
npm --prefix apps\desktop run tauri build -- --bundles nsis
```
