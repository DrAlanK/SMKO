# PhantomDNS — SMKO Transport v3.1

**Bilingual Technical Documentation (English / فارسی)**

> **Attribution / قدردانی:** This project builds upon and credits only [**MasterDnsVPN**](https://github.com/masterking32/MasterDnsVPN).

---

## English Documentation

### Overview

**SMKO Transport v3.1** is the upgraded DNS-tunnel transport layer in `/workspaces/PhantomDNS` (`internal/transportv3`). It replaces single-record, stop-and-wait forwarding with a pipelined, congestion-controlled, multi-resolver transport secured by universal AEAD encryption.

### Key Features

- **7 DNS Record Types with Auto-Probe (`RECORD_TYPE=auto`):** Supports `NULL`, `TXT`, `CNAME`, `MX`, `SRV`, `AAAA`, and `A`. Auto-probe negotiates the highest-capacity record type permitted by the upstream resolver path and falls back cleanly when restrictive resolvers strip or reject larger record types.
- **5 Speed Profiles (`SPEED_PROFILE`):**
  - `balanced` — Default equilibrium between throughput, latency, and packet overhead.
  - `turbo` — Aggressive pipelining and larger target windows for high-capacity, low-loss links.
  - `lossy` — Conservative window scaling with proactive retransmission and FEC resilience for unstable networks.
  - `stealth` — Lower burst profile and conservative pacing to minimize traffic anomalies.
  - `low_mem` — Bounded buffers and compact queues for memory-constrained VPS or embedded nodes.
- **AIMD Pipelined Scheduler:** Keeps multiple frames in flight simultaneously using Additive Increase / Multiplicative Decrease (AIMD) congestion control, adapting window size dynamically to round-trip time (RTT) and packet loss.
- **`stripe_parallel` Multi-Resolver Striping (`RESOLVER_STRATEGY=stripe_parallel`):** Distributes encoded DNS queries across multiple resolvers in parallel and reassembles ordered frames at the destination, reducing single-resolver bottlenecks.
- **Universal AEAD Security:** Derives session keys with **RFC 5869 HKDF-SHA256** and encrypts/authenticates payloads using **Method 6 `ChaCha20-Poly1305`** Universal AEAD.
- **EDNS0 & Adaptive FEC Defaults:** Uses `EDNS_BUFFER_SIZE=1232` (IPv6-safe UDP payload sizing to avoid fragmentation) and `FEC_MODE=auto` (enables forward error correction adaptively under elevated loss).

### Architecture Diagram

```text
+-------------------------------------------------------------------------+
|                           Client / Application                          |
+------------------------------------+------------------------------------+
                                     |
                                     v
+-------------------------------------------------------------------------+
|                     SMKO Transport v3.1 (Client)                        |
|  +-------------------------------------------------------------------+  |
|  | Session Crypto: RFC 5869 HKDF-SHA256 -> Method 6 ChaCha20-Poly1305|  |
|  +-------------------------------------------------------------------+  |
|  | AIMD Pipelined Scheduler | Adaptive FEC (auto) | Speed Profiles   |  |
|  | (balanced | turbo | lossy | stealth | low_mem)                    |  |
|  +-------------------------------------------------------------------+  |
|  | Record Codec & Auto-Probe: NULL / TXT / CNAME / MX / SRV / AAAA /A|  |
|  +-------------------------------------------------------------------+  |
|  | Resolver Strategy: stripe_parallel (multi-resolver fan-out)       |  |
|  +---------+-----------------------+-----------------------+---------+  |
+------------|-----------------------|-----------------------|------------+
             |                       |                       |
             v                       v                       v
       [Resolver 1]            [Resolver 2]            [Resolver N]
             |                       |                       |
             +-----------------------+-----------------------+
                                     |  (EDNS0: 1232 B)
                                     v
+-------------------------------------------------------------------------+
|                     smko-server (VPS / Authoritative)                   |
|  +-------------------------------------------------------------------+  |
|  | Frame Reassembly -> ChaCha20-Poly1305 Verify/Decrypt -> Stream I/O|  |
|  +-------------------------------------------------------------------+  |
|  | Coexists with /usr/local/bin/smko CLI & systemd unit              |  |
|  +-------------------------------------------------------------------+  |
+-------------------------------------------------------------------------+
```

### Quick Install & `systemd` Deployment

1. Confirm your repository is located at `/workspaces/PhantomDNS` and contains `internal/transportv3`.
2. Preview changes safely with `--dry-run`:

   ```bash
   chmod +x deploy_smko_v31_server.sh
   sudo ./deploy_smko_v31_server.sh --dry-run
   ```

3. Run the idempotent deployment script:

   ```bash
   sudo ./deploy_smko_v31_server.sh
   ```

   The script automatically:
   - Backs up the existing `smko-server` binary, systemd env file, and unit file under `/var/backups/smko-server/<timestamp>/`.
   - Detects CPU architecture (`amd64` / `arm64`) and builds `smko-server` from `/workspaces/PhantomDNS`.
   - Appends missing v3.1 environment defaults (`TRANSPORT_MODE=v3`, `SPEED_PROFILE=balanced`, `RECORD_TYPE=auto`, `EDNS_BUFFER_SIZE=1232`, `FEC_MODE=auto`, `RESOLVER_STRATEGY=stripe_parallel`, etc.) **without overwriting** existing `ENCRYPTION_KEY`, `DOMAIN`, or `LISTEN_ADDR`.
   - Leaves `/usr/local/bin/smko` CLI untouched.
   - Reloads/restarts `smko-server` (if its `systemd` unit exists) and prints a verification snapshot plus an exact rollback command.

### Common `systemd` Commands

```bash
sudo systemctl status smko-server
sudo journalctl -u smko-server -n 40 --no-pager
sudo systemctl restart smko-server
```

### Environment Defaults (Optional v3.1 Keys)

| Variable | Default | Description |
| :--- | :--- | :--- |
| `TRANSPORT_MODE` | `v3` | Enables SMKO Transport v3.1 pipeline |
| `SPEED_PROFILE` | `balanced` | `balanced` \| `turbo` \| `lossy` \| `stealth` \| `low_mem` |
| `RECORD_TYPE` | `auto` | Auto-probe across `NULL`/`TXT`/`CNAME`/`MX`/`SRV`/`AAAA`/`A` |
| `EDNS_BUFFER_SIZE` | `1232` | Safe EDNS0 UDP payload size (bytes) |
| `FEC_MODE` | `auto` | Adaptive forward error correction |
| `RESOLVER_STRATEGY` | `stripe_parallel` | Parallel multi-resolver query striping |
| `AEAD_METHOD` | `6` | Method 6 `ChaCha20-Poly1305` Universal AEAD |

### Simulated Benchmark Summary (64 KB Transfer Test)

> **Important Note:** The benchmark scope below reflects a **simulated 64 KB loopback/synthetic transfer test** inside the `internal/transportv3` test harness — it is **not** a live internet or cross-ISP VPS measurement. Actual throughput on a real VPS depends on upstream resolver rate limits, RTT, MTU/EDNS0 clamping, and packet loss.

| Test Dimension | Simulated Configuration | Verified Scope |
| :--- | :--- | :--- |
| Payload Size | 64 KB synthetic transfer | End-to-end framing, segmentation, ordered reassembly |
| Record Negotiation | `NULL`, `TXT`, `CNAME`, `MX`, `SRV`, `AAAA`, `A` (`auto`) | Auto-probe selection and fallback integrity |
| Scheduler | AIMD pipelined window across 5 speed profiles | Window adaptation without deadlock or truncation |
| Striping | `stripe_parallel` across multiple simulated resolvers | Parallel dispatch and out-of-order reassembly |
| Cryptography | RFC 5869 HKDF-SHA256 + Method 6 `ChaCha20-Poly1305` | Authenticated decryption and zero-corruption check |

Run your own local benchmark directly against your build:

```bash
cd /workspaces/PhantomDNS
go test -v ./internal/transportv3/...
go test -bench=. -benchmem ./internal/transportv3/...
```

### Attribution

This deployment kit and documentation credit only [**MasterDnsVPN**](https://github.com/masterking32/MasterDnsVPN).

---

## مستندات فارسی (SMKO Transport v3.1)

### معرفی

**SMKO Transport v3.1** لایه انتقال ارتقاءیافته تونل DNS در مسیر `/workspaces/PhantomDNS` (پکیج `internal/transportv3`) است که با زمان‌بندی پایپ‌لاین‌شده، رمزنگاری احرازهویت‌شده و توزیع موازی روی چند ریزالور، جایگزین ارسال سنتی تک‌درخواستی می‌شود.

### ویژگی‌های کلیدی

- **۷ نوع رکورد DNS با تشخیص خودکار (`RECORD_TYPE=auto`):** پشتیبانی از `NULL`، `TXT`، `CNAME`، `MX`، `SRV`، `AAAA` و `A` با قابلیت Auto-Probe برای انتخاب بهترین رکورد قابل‌عبور در مسیر ریزالورها و بازگشت امن در صورت محدودیت.
- **۵ پروفایل سرعت (`SPEED_PROFILE`):**
  - `balanced` — تعادل پیش‌فرض بین سرعت، تأخیر و مصرف پهنای باند اضافی.
  - `turbo` — پایپ‌لاین تهاجمی و پنجره ارسال بزرگ‌تر برای لینک‌های پرسرعت و کم‌اتلاف.
  - `lossy` — کنترل محافظه‌کارانه پنجره همراه با بازیابی سریع و FEC برای شبکه‌های ناپایدار و دارای Packet Loss.
  - `stealth` — الگوی ارسال آرام‌تر و کنترل‌شده برای کاهش الگوهای مشکوک ترافیک.
  - `low_mem` — محدودسازی بافرها و صف‌ها برای سرورهای دارای رم محدود.
- **زمان‌بند پایپ‌لاین‌شده AIMD:** مدیریت هم‌زمان چندین فریم در حال ارسال (In-Flight) با الگوریتم Additive Increase / Multiplicative Decrease بر اساس RTT و نرخ افت بسته.
- **توزیع موازی چندریزالوری (`stripe_parallel`):** پخش کوئری‌های رمزگذاری‌شده روی چند ریزالور به صورت موازی و بازسازی منظم فریم‌ها در سمت سرور.
- **رمزنگاری Universal AEAD:** اشتقاق کلید نشست با **RFC 5869 HKDF-SHA256** و رمزنگاری/احراز اصالت با **Method 6 `ChaCha20-Poly1305`**.
- **تنظیمات پیش‌فرض بهینه:** مقدار `EDNS_BUFFER_SIZE=1232` (برای جلوگیری از Fragmentation روی UDP/IPv6) و `FEC_MODE=auto` برای تصحیح خطای تطبیقی.

### نصب سریع و اجرای `systemd`

۱. مطمئن شوید مخزن در مسیر `/workspaces/PhantomDNS` قرار دارد و پوشه `internal/transportv3` موجود است.
۲. ابتدا با `--dry-run` تغییرات را بدون اعمال واقعی بررسی کنید:

```bash
chmod +x deploy_smko_v31_server.sh
sudo ./deploy_smko_v31_server.sh --dry-run
```

۳. اسکریپت را برای استقرار امن و Idempotent اجرا کنید:

```bash
sudo ./deploy_smko_v31_server.sh
```

این اسکریپت از باینری قبلی، فایل محیطی (`env`) و فایل سرویس بکاپ می‌گیرد، معماری سیستم (`amd64` یا `arm64`) را خودکار تشخیص می‌دهد، متغیرهای اختیاری نسخه v3.1 را بدون بازنویسی `ENCRYPTION_KEY`، `DOMAIN` و `LISTEN_ADDR` اضافه می‌کند، ابزار خط فرمان `/usr/local/bin/smko` را دست‌نخورده نگه می‌دارد و در صورت وجود سرویس `systemd` آن را راه‌اندازی مجدد و بررسی می‌کند.

### خلاصه بنچمارک شبیه‌سازی‌شده (تست انتقال ۶۴ کیلوبایتی)

> **توجه مهم:** این بررسی بر اساس **تست شبیه‌سازی‌شده انتقال ۶۴ کیلوبایتی (Simulated 64 KB Transfer Test)** در محیط آزمایشی `internal/transportv3` تعریف شده است و **نتیجه اندازه‌گیری واقعی اینترنت یا VPS نیست**. سرعت نهایی روی سرور واقعی به محدودیت‌های ریزالورها، RTT، پشتیبانی از EDNS0 و میزان Packet Loss شبکه بستگی دارد.

برای اجرای تست و بنچمارک روی سیستم خودتان:

```bash
cd /workspaces/PhantomDNS
go test -v ./internal/transportv3/...
go test -bench=. -benchmem ./internal/transportv3/...
```

### قدردانی

این پروژه و مستندات فقط به [**MasterDnsVPN**](https://github.com/masterking32/MasterDnsVPN) ارجاع و اعتبار می‌دهند.
