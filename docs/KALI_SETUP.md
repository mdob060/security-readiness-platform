# Installing and running AEGIS on Kali Linux (VMware)

> Take a VMware **snapshot** before any major update. Recommended VM: 4 GB RAM (6 GB is more comfortable), 2+ CPUs, 25 GB free disk.

## Fastest way: one command
Download `kali_install.sh` and `AEGIS-v4.0.0-source.zip` to `~/Downloads`, then:
```bash
cd ~/Downloads && bash kali_install.sh
```
It installs everything, starts AEGIS, runs the live self-test and prints the admin password. Sections 1–2 below are the same steps done by hand.

## 1. Prerequisites (once)
```bash
sudo apt update
sudo apt install -y docker.io docker-compose python3 python3-venv python3-pip curl jq unzip haproxy
sudo systemctl enable --now docker
sudo usermod -aG docker $USER      # then log out and back in (or use sudo with docker commands)
docker version && docker compose version     # Compose v2 is required (the "docker compose" command)
```
If `docker compose` is missing (only the old `docker-compose` exists):
```bash
sudo apt install -y docker-compose-plugin || sudo apt install -y docker-compose-v2
```

## 2. Run (the Docker method: HAProxy + 3 gateways + PostgreSQL)
```bash
unzip AEGIS-v4.0.0-source.zip -d ~
cd ~/security-readiness-platform
python3 scripts/generate_keys.py           # signing keys + .env (database password and admin token)
docker compose up --build -d               # the first build takes 2–5 minutes
docker compose ps                          # all should be Up / healthy
cat data/initial_admin_password.txt        # the admin password (appears after the first start)
make verify                                # live check of every part (19 checks, PASS/FAIL)
```
Open Firefox at **http://127.0.0.1:8080**. A 20-second splash screen plays, then the login page. Sign in as `admin` with the password from the file.

> **Want a real application?** Desktop app with a menu icon, protecting your real network and devices, deploying to the internet, and a mobile app: see [REAL_DEPLOYMENT.md](REAL_DEPLOYMENT.md).

Change the password right away from the **"My account"** page, and you can enable two-factor authentication (TOTP) from there too.

Useful URLs:

| URL | What it is |
|---|---|
| http://127.0.0.1:8080 | The console (through HAProxy) |
| http://127.0.0.1:8404 | Live HAProxy stats: shows gw-1/2/3 and the state of each |
| http://127.0.0.1:8080/api/docs | API documentation (Swagger) |
| http://127.0.0.1:8080/p/demo-bank/portal/ | Demo bank application (protected by the gateways) |

Or with `make`: `make up`, `make password`, `make logs`, `make down`, `make drill`, `make restore`, `make bench`.

## 3. Real failover test
```bash
docker stop aegis-gw-1        # a real crash of the primary gateway
# the console keeps working: the top bar shows the serving gateway is now gw-2
docker stop aegis-gw-2        # now gw-3 serves
docker start aegis-gw-1 aegis-gw-2   # gw-1 takes back the lead after 3 healthy heartbeats
```
Or from the console: **Gateway cluster → Stop**, which is a safe drill that doesn't require stopping the container.

## 4. Running without Docker (alternative)
```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python3 scripts/run_local.py      # uses SQLite + HAProxy if installed (or a built-in balancer)
```

## 5. Optional
* **A real AI brain for the agent:** put `ANTHROPIC_API_KEY=...` in `.env` and then run `docker compose up -d`. Without it, the agent runs on an offline Arabic/English rules engine.
* **Prometheus + Grafana:** `docker compose --profile monitoring up -d` (ports 9090 and 3000).
* **Your university details:** edit `config/branding.json` (university name, supervisor, logo), then run `docker compose restart gw-1 gw-2 gw-3`.
  For the university logo, put `logo.png` (or `logo.svg`) in the `config/` folder and it will appear automatically on the welcome screen and in the reports.

## 6. Troubleshooting

| Problem | Fix |
|---|---|
| `run "python3 scripts/generate_keys.py" first` | You didn't generate the keys. Run the command, then `up` again. |
| `permission denied ... docker.sock` | Use `sudo docker compose ...` or join the docker group (step 1). |
| `toomanyrequests` from Docker Hub | Wait a little, or run `docker login`. |
| `port is already allocated` (8080) | Another program is using the port. Stop it, or change `127.0.0.1:8080:8080` in docker-compose.yml. |
| The password file doesn't appear | `docker compose logs gw-1 \| grep "initial superadmin"` |
| You forgot the password or locked yourself out with MFA | `docker compose exec gw-1 python scripts/manage_users.py passwd admin` (or `mfa-off admin`) |
| PermissionError on `data/` or `keys/` | Re-run `python3 scripts/generate_keys.py` as the same user that owns the folder (it writes `LOCAL_UID`/`LOCAL_GID` into `.env`), then `docker compose up -d`. |
| Wipe all data and start over | `docker compose down -v && rm -f data/initial_admin_password.txt` |
| `429 Too Many Requests` / `toomanyrequests` while pulling images | Docker Hub rate limit. Run `echo AEGIS_REGISTRY=mirror.gcr.io/library >> .env` and then `docker compose up --build -d` (the installer does this automatically). |
| `make verify` reports a FAIL | Open `results/verify-*.md`: each line names the part that failed. `docker compose ps` and `docker compose logs gw-1` show the cause. |
