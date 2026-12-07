# تجهيز Kali Linux داخل VMware

> خذ **Snapshot** قبل أي تحديث كبير. لا تخلط مستودعات Debian مع Kali.

## 1. التحقق والتحديث
```bash
cat /etc/os-release
cat /etc/apt/sources.list.d/kali.sources   # (or /etc/apt/sources.list on older images)
sudo apt update
sudo apt full-upgrade        # راجع قائمة الحزم المحذوفة قبل الموافقة
```

## 2. الأدوات
```bash
sudo apt install -y git curl wget jq ca-certificates gnupg python3 python3-venv python3-pip \
  python3-dev build-essential docker.io docker-compose nmap tcpdump tshark wireshark-common openssl
```
لا تثبّت `kali-linux-everything`.

## 3. Docker
```bash
sudo systemctl enable --now docker
sudo docker version
docker-compose version || docker compose version
```
مجموعة `docker` تمنح صلاحيات قريبة من root. استخدم `sudo` أو قرّر عن وعي إضافة المستخدم للمجموعة.

## 4. تشغيل AEGIS
```bash
cd aegis
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
pytest -q                                   # 73 passed
python scripts/generate_keys.py
LOCAL_UID=$(id -u) LOCAL_GID=$(id -g) sudo -E docker compose up --build -d
#   Compose v1:  LOCAL_UID=$(id -u) LOCAL_GID=$(id -g) sudo -E docker-compose up --build -d
curl -i http://127.0.0.1:8080/fetch         # X-AEGIS-Verified: true
```
بدون Docker: `python scripts/run_local.py`.

## 5. أدوات الفحص (على مختبرك فقط)
```bash
nmap -sV -p 8080 127.0.0.1                  # only the gateway should be exposed
sudo tcpdump -i any -A port 8080            # observe headers (local lab)
# OWASP ZAP: point the baseline scan at http://127.0.0.1:8080/ (with AEGIS_LAB_MODE=false)
```

## 6. مشاكل شائعة
| المشكلة | الحل |
|---|---|
| `permission denied` على `keys/private` داخل الحاوية | شغّل مع `LOCAL_UID=$(id -u) LOCAL_GID=$(id -g)` (و `sudo -E` للحفاظ على المتغيرات) |
| `AEGIS_ADMIN_TOKEN` مطلوب | شغّل `python scripts/generate_keys.py` من جذر المشروع (يكتب `.env`) |
| المنفذ 8080 مستخدم | غيّر `127.0.0.1:8080:8000` في `docker-compose.yml`، أو `run_local.py --port 8081` |
| رفض `rollback` بعد إعادة تشغيل الأصل | تأكد من وجود volume `./data/origin`، فإصدارات المحتوى يجب أن تبقى متزايدة |
| الـ SW لا يعمل | Service Workers تتطلب `localhost` أو HTTPS، و Ed25519 في WebCrypto يتطلب متصفحاً حديثاً (Chromium 137+ / Firefox 129+) |
