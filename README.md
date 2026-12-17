# Sightline

Sightline is an agentless IT asset inventory. It finds servers, switches, printers, Windows workstations, network gear and IoT devices with SNMP, WMI, SSH, TCP probes and cloud APIs. It installs no software on targets.

## Setup

You need Node.js 24 or newer and npm.

```bash
npm install
npm run build
```

The first start creates `data/sightline.db` and fills it with a sample workspace. Delete the database files in `data/` to start again from the sample data.

## Run

Production (one server for the API and the built UI):

```bash
npm start
```

Open http://localhost:3000.

Development (API with auto-reload and Vite with hot reload):

```bash
npm run dev
```

Open http://localhost:5173. The API runs on port 3000 and Vite sends `/api` requests to it.

`npm run typecheck` checks the TypeScript code. `npm run build` does this and builds the UI.

## Run on Windows

Install Node.js 24 or newer. In PowerShell or cmd, run these commands in the Sightline folder:

```powershell
npm install
npm run build
npm start
```

Open http://localhost:3000. Allow inbound TCP port 3000 in Windows Firewall if other machines must connect.

Impacket is not needed on Windows. Sightline uses PowerShell and `Get-CimInstance` for WMI.

### If a WMI test fails

- **Firewall:** On the target, enable the built-in **Windows Management Instrumentation (WMI-In)** inbound rule for the network profile. WMI uses TCP port 135 and the dynamic port range (49152–65535 on current Windows).
- **Account rights:** Use an account that is a local administrator on the target, or one with WMI and DCOM rights. Enter the domain for a domain account. For a local account on the target, try the target computer name as the domain.
- **Checks:** In PowerShell on the Sightline host, run `Test-NetConnection <target> -Port 135`. Confirm the target WMI service (`Winmgmt`) runs. Check the profile username, domain and password. Run the WMI test again. Read the error text in the test result or scan log.

## Automatic updates on Windows

Sightline can update itself from the private GitHub repo `robsiefken/sightline-inventory`. Freebuff pushes changes to the repo. A Windows scheduled task on the laptop checks the repo every 5 minutes. When a new commit arrives, it runs `npm ci`, builds the UI and restarts Sightline.

Install Git for Windows and Node.js 24 or newer first.

1. In a normal PowerShell window, clone the repo once and sign in to GitHub when Git asks:

```powershell
git clone https://github.com/robsiefken/sightline-inventory.git "$env:USERPROFILE\Sightline"
```

2. Open PowerShell as Administrator and run the installer:

```powershell
powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\Sightline\scripts\windows\install-windows.ps1"
```

The installer creates the scheduled task `SightlineAutoUpdate`. It starts Sightline at logon, checks for updates every 5 minutes, and restarts it after a new build. Pass `-InstallDir` or `-Port` to use a different folder or port.

Logs are in the install folder: `logs\updater.log`, `logs\build.log`, `logs\app.log` and `logs\app-error.log`. Do not edit files in the install folder directly. Local changes block `git pull`. Make changes through Freebuff and the GitHub repo.

## Tests

Run the API tests with:

```bash
npm test
```

The tests start a separate Sightline server on a free port with a temporary database and test key. They do not touch `data/` or send traffic to real devices.

They cover scan target validation and a demo scan, secret encryption and redaction, sample credential and cloud errors, schedules, findings, and CSV and JSON exports.

## Environment variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `3000` | Port for the production server. In `npm run dev`, leave `PORT` unset: the Vite proxy points to port 3000. |
| `SIGHTLINE_DATA_DIR` | `./data` | Folder for the SQLite database and the key file. |
| `SIGHTLINE_ENCRYPTION_KEY` | (none) | Key that encrypts saved credentials and cloud secrets with AES-256-GCM. Use 64 hex characters for a 256-bit key. Other text is hashed with SHA-256 to make a key. If you do not set it, Sightline creates `data/.secret.key` on first start. |

Keep the same key for the life of the database. If the key changes, saved secrets cannot be read.

Example:

```bash
PORT=8080 SIGHTLINE_DATA_DIR=/var/lib/sightline npm start
```

## Live-scan safety limits

- Live scans and scheduled live scans accept IPv4 only. Hostnames are not valid targets.
- Targets must be inside these ranges: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `127.0.0.0/8` or `169.254.0.0/16`. Public addresses are rejected.
- One scan can cover at most 256 addresses. A CIDR block must be `/24` or smaller. An explicit range must have 256 addresses or fewer.
- Sightline sends read-only probes and queries. It does not install agents or make changes on targets.
- Demo lab mode sends no packets. It creates synthetic results and accepts any IPv4 target.

## Enable WMI on Linux with Impacket

On Windows, Sightline uses PowerShell `Get-CimInstance` and needs no extra install. On Linux and macOS, run this command once in the Sightline folder:

```bash
npm run setup:wmi
```

The script creates an isolated Python environment in `.sightline/impacket-venv` and installs Impacket there. It needs Python 3 with the `venv` module. On Debian or Ubuntu, install `python3-venv` if the script asks for it. Sightline finds this environment automatically, with no change to `PATH`.

You can also run `bash scripts/setup-wmi.sh` directly. Reload the Integrations page after the script finishes. WMI is ready when Sightline finds Impacket and you add a WMI credential profile. Then select the **WMI** protocol and that profile for a scan. The account needs rights to query Windows Management Instrumentation on each target.

Sightline also finds Impacket scripts on `PATH` (`impacket-wmiexec`, `wmiexec.py` or `impacket-wmiexec.py`). If you prefer pipx, run `pipx install impacket` and make sure `~/.local/bin` is on `PATH`.
