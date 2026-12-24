# SMKO — تانل پرسرعت و مقاوم DNS

**SMKO** یک تانل DNS پرسرعت، کم‌تاخیر و مقاوم برای شبکه‌های محدود است که بر پایه نسخه Go پروژه **[MasterDnsVPN](https://github.com/masterking32/MasterDnsVPN)** ساخته و اصلاح شده است (با الهام معماری از ایده‌های کاربردی در `vaydns` و `noizdns`).

---

## نصب تک‌خطی سرور (Linux `amd64` / `arm64`)

```bash
curl -fsSL https://raw.githubusercontent.com/DrAlanK/SMKO/main/install.sh | sudo bash
```

بعد از نصب، در هر زمان با دستور زیر منوی تعاملی مدیریت باز می‌شود:

```bash
sudo smko
```

یا دستورات مستقیم:

```bash
sudo smko --status          # بررسی سلامت سرویس، پورت 53 و sysctl
sudo smko --logs            # مشاهده لاگ زنده (journald)
sudo smko --client-config   # نمایش کانفیگ آماده کلاینت (client_config.toml + کلید)
sudo smko --update          # بروزرسانی باینری سرور از Releases یا سورس
sudo smko --uninstall       # حذف کامل و بازیابی systemd-resolved و فایروال
```

> **نکته:** اسکریپت `install.sh` ابتدا باینری آماده را از GitHub Releases دانلود و با `SHA256SUMS.txt` راستی‌آزمایی می‌کند؛ اگر Release موجود نباشد به‌صورت خودکار از سورس با Go `1.25.0` بیلد می‌گیرد.

---

## راهنمای تنظیم DNS در Cloudflare

برای این که ترافیک تانل از resolverهای عمومی به سرور `smko-server` شما هدایت شود، فقط **دو رکورد** در Cloudflare نیاز است:

| نوع رکورد | نام (Name) | مقدار (Content) | Proxy Status |
| :--- | :--- | :--- | :--- |
| **`A`** | `ns1` (یا `ns`) | `<IP عمومی VPS شما>` | **DNS Only (ابر خاکستری)** |
| **`NS`** | `v` (زیردامنه تانل) | `ns1.example.com` | — |

> **چرا رکوردهای `TXT` / `AAAA` / `NULL` را در Cloudflare نمی‌سازیم؟**  
> چون رکورد `NS` کل زیردامنه `v.example.com` را به سرور خودتان تفویض (delegate) می‌کند و پاسخ‌دهی واقعی به کوئری‌های تانل مستقیماً توسط `smko-server` روی پورت `53/UDP` انجام می‌شود.

---

## انواع رکوردهای DNS پشتیبانی‌شده (بررسی‌شده از کد واقعی)

در `internal/dnsparser/transport.go` (تابع `BuildVPNResponsePacket`) وضعیت دقیق پشتیبانی سرور به این شکل است:

| نوع رکورد | وضعیت پشتیبانی در `smko-server` | توضیح |
| :--- | :--- | :--- |
| **`TXT`** | ✅ پشتیبانی کامل (پیش‌فرض) | بالاترین ظرفیت و پایداری |
| **`A`** | ✅ پشتیبانی کامل | `buildMultiRRResponsePacket` + `EncodeRDataA` |
| **`AAAA`** | ✅ پشتیبانی کامل | `buildMultiRRResponsePacket` + `EncodeRDataAAAA` |
| **`CNAME`** | ✅ پشتیبانی کامل | `EncodeRDataCNAME` |
| **`SRV`** | ✅ پشتیبانی کامل | `EncodeRDataSRV` |
| **`NULL`** | ❌ پشتیبانی نمی‌شود | به شاخه پیش‌فرض (`TXT`) می‌رود |
| **`MX`** | ❌ پشتیبانی نمی‌شود | به شاخه پیش‌فرض (`TXT`) می‌رود |

---

## راه‌اندازی کلاینت (Linux / Windows / macOS)

۱. خروجی آماده کلاینت را از سرور بگیرید:
```bash
sudo smko --client-config
```
۲. آن را در فایل `client_config.toml` ذخیره کنید (کلیدها باید با حروف بزرگ و مطابق نسخه `CONFIG_VERSION = "12"` باشند):
```toml
DOMAINS = ["v.example.com"]
DATA_ENCRYPTION_METHOD = 5
ENCRYPTION_KEY = "<کلید ۳۲ کاراکتری hex از سرور>"

PROTOCOL_TYPE = "SOCKS5"
LISTEN_IP = "127.0.0.1"
LISTEN_PORT = 18000
SOCKS5_AUTH = false

RESOLVER_BALANCING_STRATEGY = 3
CONFIG_VERSION = "12"
```
۳. یک فایل `client_resolvers.txt` بسازید (هر خط یک resolver):
```text
1.1.1.1:53
8.8.8.8:53
```
۴. کلاینت را اجرا و تست کنید:
```bash
./smko-client -config client_config.toml -resolvers client_resolvers.txt
```
تست خروجی SOCKS5:
```bash
curl --socks5-hostname 127.0.0.1:18000 -m 15 https://api.ipify.org
```

---

## معماری و امنیت انتقال

- **کلیدها و رمزنگاری:** پشتیبانی از روش‌های `0` (None)، `1` (XOR)، `2` (ChaCha20)، `3` (AES-128-GCM)، `4` (AES-192-GCM) و `5` (**AES-256-GCM**، پیش‌فرض در `install.sh`).
- **لایه انتقال SMKO:** قابلیت استفاده از طراحی X25519 + HKDF-SHA256 + ChaCha20-Poly1305 AEAD، حفاظت ضد-بازپخش (anti-replay)، بسته‌بندی RFC 1035، ARQ بر پایه Jacobson/Karn با SACK و تصادفی‌سازی حروف بزرگ/کوچک (`0x20` casing).
- **بخش سرور:** سرویس سخت‌سازی‌شده `systemd` با کاربر غیر-root (`smko`)، قابلیت محدود `CAP_NET_BIND_SERVICE`، محدودیت `LimitNOFILE=65535` و تنظیم بافرهای UDP در کرنل (`16 MB`).

---

## عیب‌یابی سریع

- **تداخل پورت `53/UDP`:** اگر `systemd-resolved` فعال است، `install.sh` به‌صورت برگشت‌پذیر فایل `/etc/systemd/resolved.conf.d/smko-no-stub.conf` را می‌سازد و با `sudo smko --uninstall` آن را برمی‌گرداند.
- **فایروال ابری/هاست:** مطمئن شوید پورت `53/UDP` هم در فایروال سیستم‌عامل (`ufw`/`firewalld`/`iptables`) و هم در پنل ارائه‌دهنده VPS باز است.
- **خطای نسخه Go:** مخزن از `go 1.25.0` استفاده می‌کند؛ در صورت بیلد از سورس، `install.sh` نسخه Go را بررسی و در صورت نیاز نسخه سازگار را نصب می‌کند.
- **عدم تطابق کلید یا دامنه:** مقدار `DOMAINS` و `DATA_ENCRYPTION_METHOD` و `ENCRYPTION_KEY` در کلاینت باید دقیقاً با `DOMAIN`، `DATA_ENCRYPTION_METHOD` و محتوای `/etc/smko/encrypt_key.txt` سرور یکی باشد.

---

## قدردانی

- **[MasterDnsVPN](https://github.com/masterking32/MasterDnsVPN)** — پروژه مرجع بالادستی (upstream).
- الهام‌گرفته‌شده از تجربیات فنی **`noizdns`** و **`vaydns`** در بهینه‌سازی انتقال و نصب سرور DNS.
