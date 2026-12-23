# Sightline

Sightline is an agentless IT asset inventory. It finds servers, switches, printers, Windows workstations, network gear and IoT devices with SNMP, WMI, SSH, TCP probes and cloud APIs. It keeps no software on targets. Windows scans use a temporary local scanner service that removes itself when the scan finishes.

## Setup

You need Node.js 24 or newer and npm. Download and install Node.js from https://nodejs.org/en/download. The Node.js installer includes npm.

On Windows, install Git from PowerShell with this command:

```powershell
winget install --id Git.Git -e --source winget
```

Open a new PowerShell window after the install.

```bash
npm install
npm run build
```

The first start creates `data/sightline.db` with an empty inventory and no users. The first page is a setup screen where you create the administrator account. Delete the database files in `data/` to start again with an empty inventory and the first-run setup screen.

## Run

Production (one server for the API and the built UI):

```bash
npm start
```

Open http://localhost:3000. Create the first administrator account on the setup screen, then sign in.

Development (API with auto-reload and Vite with hot reload):

```bash
npm run dev
```

Open http://localhost:5173. The API runs on port 3000 and Vite sends `/api` requests to it.

`npm run typecheck` checks the TypeScript code. `npm run build` does this and builds the UI.

## Users, roles and permissions

Sightline uses local user accounts. Usernames are email addresses. Passwords are hashed with scrypt. Each password must have at least 8 characters, 1 uppercase letter, 1 lowercase letter, 1 number and 1 symbol. Sign-in sessions use an HTTP-only cookie and last 7 days.

- **First user:** The first page after install is a setup screen. Create the administrator account there.
- **Administrator:** Open **Users & roles** to create users, set roles, reset passwords, disable accounts, and create or edit custom roles.
- **Own password:** Click your name in the sidebar to open the account menu, then choose **Change password**. Enter your current password and a new password. Any signed-in user can do this without the users and roles permission. A password change signs out other sessions and keeps this session active.
- **Built-in roles:** **Administrator** has all permissions. **Technician** can view and edit inventory, resolve findings, run scans and view integrations. **Viewer** can only view the overview, assets, findings and reports.
- **Permissions:** View inventory, edit assets, manage findings, view discovery, run discovery, view integrations, manage integrations, and manage users and roles.
- **Checks:** The server checks your permissions on every API request. Hidden buttons and pages in the UI are a convenience; they do not replace the server checks.

Safeguards: you cannot delete or disable your own account or change your own role. Sightline always keeps at least one active user who can manage users and roles. Built-in roles can be edited and reset to their defaults, but they cannot be deleted. A role cannot be deleted while users still use it.

Administrators can use **Edit device** on an asset to change its system profile, network settings and network services. Technicians can change only business criticality, status, owner, location, department, tags and notes. Manual edits stay in place when later scans find different values.

## Run on Windows

Download and install Node.js 24 or newer from https://nodejs.org/en/download. The Node.js installer includes npm. Open a new PowerShell or cmd window, then run these commands in the Sightline folder:

```powershell
npm install
npm run build
npm start
```

Open http://localhost:3000. Allow inbound TCP port 3000 in Windows Firewall if other machines must connect.

Impacket is not needed on Windows. Sightline uses PowerShell and `Get-CimInstance` for WMI.

### SNMP vendor facts

SNMP profiles read the standard MIB-II system group. For Cisco, HP, Sophos, Linksys and TP-Link devices, Sightline also reads read-only vendor MIB objects. It fills the model, serial number and firmware when the device returns them. The OID list is in `server/collectors/snmp-mibs.ts`. If a vendor object is not supported, Sightline uses the system description and standard objects. For each SNMP device, the scan log shows one **SNMP MIB fields** line with the matched vendor MIB, `sysObjectID`, and if each of model, serial and firmware was READ or MISSING. The line also shows the fallback value when one exists. The SNMP connection test shows the same field result.

### LLDP topology scan

The **LLDP topology** scan profile reads the standard LLDP-MIB over SNMP. It does not need the Omada Open API or a paid Omada plan, so it works with Omada Cloud Essentials. Turn on SNMP v2c and LLDP on each TP-Link EAP and switch, then save one SNMP v2c profile with the read-only community string. The scan reads the local port table (`lldpLocPortTable`), the neighbour table (`lldpRemTable`) and the management address table (`lldpRemManAddrTable`). From each neighbour it reads the system name, system description, chassis ID and MAC, port ID and description, capability flags (bridge, WLAN access point, router) and management IP address. Sightline links the neighbour to the device that answered SNMP. If the neighbour did not answer SNMP, Sightline adds it to the inventory from the LLDP data, with the type, manufacturer, model, MAC and IP it can derive. The asset page has an **LLDP neighbors** table in the **Network & services** card, before **Additional IP configurations**. It lists the local port, neighbor, neighbor port and capabilities for each link, and shows the link count. Sightline records each link on both assets, so the neighbor asset also shows the return link when Sightline knows it. The link details also stay in the asset notes. The scan log shows one **LLDP** line with the number of neighbour links and devices. LLDP does not give serial numbers or firmware for EAPs. Use an SNMP profile with the TP-Link vendor MIB on the EAP itself to read the serial number and firmware when the model supports it.

### Asset status ping

Sightline checks if an inventoried asset answers ICMP echo requests (ping). When a user with edit inventory permission opens an asset page, Sightline sends one quick ping to the asset IP. Users with view-only permission do not start a ping and cannot use the status check endpoint. If the host replies, the asset status changes to **Online**. If the host does not reply, Sightline tries TCP ports 80, 443, 22, 445, 3389, 9100, 631 and 8080 before it marks the asset **Offline**. A TCP connection or a refused TCP connection proves the host is up, so the status changes to **Online**. A host unreachable error on TCP changes the status to **Offline**. If no TCP probe confirms either state, the status does not change, because the host may block both ICMP and TCP probes. If the ping cannot run, the status does not change. This can happen when the server does not allow raw ping or the `ping` command is missing. Assets with no IP address are skipped.

A background sweep runs once when the server starts, then every 82 minutes. The startup sweep makes statuses fresh after a restart. The sweep checks only real inventory assets with an IP address. It skips demo assets and assets with no IP or a blank IP. It sends up to 16 pings at the same time. The server log shows one line for each sweep that checks at least one asset, for example `[asset-ping] checked 2 assets · 1 online · 1 offline`.

A status set by hand stays protected. A ping result does not overwrite it. If the ping result is different, Sightline shows it as a pending change with source **Network probe**. Accept the change on the asset page to use the ping value. If the ping result matches the manual value, Sightline clears the pending change. A quick ping uses the server `ping` command with one echo request and a short wait. It passes the IP address as a checked argument without a shell. If the ping result matches the current status, Sightline does not write to the asset, so the Updated time stays the same.

### Printer health

For SNMP printers, Sightline also reads the standard RFC 3805 Printer MIB and HOST-RESOURCES-MIB printer objects. The asset page has a **Printer health** section. It shows the printer state, toner and other supply levels, active errors, paper trays, the control-panel message, detected error conditions and the total page count. The supply list shows a level bar and marks low or empty toner and full waste containers. The alerts list shows active errors such as paper jams, out of paper, open covers, missing trays, empty supplies and parts that need replacement. It also reads the HOST-RESOURCES-MIB printer error state bits, which many printers support even when they do not fill the Printer MIB alert table. Printer problems also create open findings on the printer asset in the **Printer health** category. A printer error, paper jam, out-of-paper condition, low toner, empty toner or part that needs replacement each creates one finding with a description, severity and suggested fix. Parts that need replacement include maintenance kits, drums, fusers, developers, waste containers and other replacement supplies. Repeat scans do not create duplicate findings while the same finding stays open. When a later scan no longer reports an open printer problem, Sightline resolves that finding automatically so fixed printers do not stay open on Findings and Reports. Technicians can see these findings on the dashboard, the Findings page, the asset page and the **Printer health findings** section on the Reports page. The Reports section shows the problem details, suggested fix and asset link for each open printer finding. The open findings count on the Reports page also includes them. Resolve a finding when the problem is fixed. The scan log adds one **SNMP printer health** line for each SNMP printer with the state, supply counts, active alert counts, tray counts and page count. Not all printers support every object. If a printer does not answer a table, Sightline leaves that part empty and shows the data the printer does return.

### Network Tools

The **Network Tools** page has six read-only checks that run from the Sightline server. The DNS lookup shows IPv4 and IPv6 addresses for a host name and tries a reverse lookup for an IPv4 address. The URL status checker requests a URL and shows the HTTP status, the final address after redirects and the response time. The WHOIS lookup shows domain registration or IP network details from RDAP, the structured WHOIS service. Set `SIGHTLINE_RDAP_BASE_URL` to use another RDAP service or a local mirror. The default is `https://rdap.org`. The TCP port check tests if a host accepts a connection on one TCP port. The ping test sends four ICMP echo requests to a host and shows the reply count, packet loss and reply times. The visual traceroute shows the path to a host, up to 15 hops, on a world map. It uses the ipwho.is service to show the approximate city and country of each public hop. Sightline caches each IP location result in memory for 24 hours so repeated traceroutes do not use more ipwho.is lookups. Set `SIGHTLINE_IPWHO_CACHE_TTL_MS` to change the cache time. Sightline caches failed lookups for one minute. This includes network errors, invalid replies and rate-limit responses. Set `SIGHTLINE_IPWHO_FAILURE_CACHE_TTL_MS` to change the failure cache time. Use the zoom in and zoom out buttons to change the map scale. Private and local hops do not have a map location. Ping runs the server `ping` command and traceroute runs `tracert` on Windows or `traceroute` on Linux and macOS. Both pass the host as a checked argument without a shell. None of the tools run commands on targets.

### Shared Contacts

The **Network Tools** page has a **Shared Contacts** button. It opens the Google Workspace Shared Contacts Manager inside Sightline. The manager uses your Sightline sign-in. Users with **View inventory** can read contacts and export CSV. Users with **Edit assets** can also add or edit contacts, import CSV, import from Google, sync to Google, change Google settings and change the schedule. It keeps its contact list in a separate SQLite file at `data/shared-contacts.sqlite` (or beside `sightline.db` when `SIGHTLINE_DATA_DIR` is set). The manager can import shared contacts from Google, add or edit contacts, import and export CSV files, sync changes to Google and run the optional 15-minute scheduled sync. It also reads the `GOOGLE_*` values from `.dev.vars` or the server environment. The contacts app uses only your Sightline sign-in. It has no separate local admin login or local account tables.

To connect Google:

1. In the Google Cloud Console, create or select a project and enable the **Contacts API** (Domain Shared Contacts API).
2. Set the OAuth consent screen to **Internal** and add the scope `https://www.google.com/m8/feeds`.
3. Create an OAuth client ID of type **Web application** and add this authorized redirect URI: `http://localhost:3000/api/shared-contacts/oauth/callback`. Replace `localhost:3000` with the address and port you use to open Sightline. If you use a host name or IP other than `localhost` or `127.0.0.1`, use `https://` and that host name. The **Google Settings** dialog shows the redirect URI for the current app address, with a **Copy** button next to it.
4. In Sightline, open **Network Tools**, select **Shared Contacts** and then select **Google Settings**. Enter the Workspace domain, OAuth client ID and OAuth client secret.
5. Select **Generate refresh token**. A Google window opens. Sign in as a Google Workspace super admin and approve access. The app receives the refresh token and saves it with the domain and client values in the local SQLite database.
6. Select **Import from Google** or **Sync to Google**.

You can also paste a refresh token yourself and select **Save settings**. Empty fields use the values from `.dev.vars` or the server environment.

### Website monitors

The **Website monitors** page lets users add website URLs and check uptime, HTTP status and response time. Each URL has its own check frequency from every minute to every day. Sightline sends one read-only GET request per check and marks a website up when it returns HTTP 200 to 399. The page shows the last status, the 24-hour uptime percent and recent check results. For https:// URLs, each check also reads the SSL certificate expiry date. The monitor card shows the expiry date. It shows an amber warning when the certificate expires in 30 days or less, and a red warning when it expires in 7 days or less or has expired. Users with inventory edit permission can add, edit, pause, run a check now or delete a monitor. When a monitor goes down or recovers, Sightline records a website alert and an activity entry. The top bar has a **Website alerts** button with a count of unseen notices and active failures. A notice bar shows active website failures on every page while they last. New down and recovery alerts also show a toast notice. A manual **Check now** shows one toast for that check. It does not also show the Website alerts toast for the same result. The **Website alerts** menu has a **Turn on** button for optional browser desktop notifications. When enabled, a website down, recovery or certificate alert shows a desktop notification while the Sightline tab is in the background. The setting is saved for each user in the browser. For HTTPS monitors, the same alert system warns when a certificate expires in 30 days or less or has expired. These certificate warnings appear in the **Website alerts** menu, the top-bar count, a notice bar on every page and a toast when first noticed. When desktop notifications are on and the Sightline tab is in the background, a new expiring or expired certificate warning shows a desktop notification instead of a toast. When the warning clears because the certificate is renewed or the monitor is paused or no longer uses HTTPS, Sightline adds a recovery notice to the alert history.

### Windows power actions

For a Windows computer or server, the asset page header has **Log out user**, **Shut down** and **Restart** buttons. These buttons send a real command to the target. Users need the edit assets permission to see and use them. Sample assets and non-Windows assets cannot use these actions. Sightline accepts only private network targets and targets on the local host.

The action uses a saved real WMI credential profile. Sightline uses the WMI profile from the last scan when it exists. If not, it uses a profile whose host hint matches the asset IP or hostname, or the only WMI profile. If more than one WMI profile exists and no host hint matches, choose a profile in the confirmation dialog. The WMI account needs local administrator rights on the target. Each action asks for confirmation first, shows a toast and adds an activity entry to the asset.

The action calls `Win32_OperatingSystem.Win32Shutdown` with flags 0 (log out the current user), 1 (shut down) or 2 (restart). It does not force close apps. Save open work on the target before you use these buttons.

### Windows command runner

For a Windows computer or server discovered with WMI, the asset page header has a **Run command** button. Users need the edit assets permission to see and use it. Sample assets, non-Windows assets and assets without a saved WMI discovery credential cannot use it.

The command runs locally on the target through a temporary Windows command agent. Sightline starts the agent over WMI with the saved WMI credential used during discovery for that asset. The agent downloads a one-time PowerShell script, runs the command under that discovery account, posts the output back to Sightline and removes its files. It does not install a Windows service and does not run the command as `LocalSystem`. Sightline saves the WMI profile that succeeds during a live scan. For older assets, it recovers the WMI profile from the last scan.

Choose **PowerShell** or **Command Prompt**, enter one command and select **Run command**. The asset page shows the exit code, duration, standard output and standard error. The command runs non-interactively and stops when the timeout expires. Standard output and standard error are limited to 64 KB each. The default timeout is 60 seconds. Set `SIGHTLINE_WINDOWS_COMMAND_TIMEOUT_MS` to change it, up to 300000 ms. The target must reach the Sightline callback URL, as with the temporary Windows scanner service. Sightline records the shell, exit code or timeout, duration and discovery profile in the asset activity, but not the command text or output. Commands can change files, services and settings on the target.

### SSH terminal

For an asset discovered over SSH, the asset page header has an **SSH terminal** button. Users need the edit assets permission to use it. The terminal connects with the saved SSH discovery credential. A session closes automatically after 5 minutes without keyboard input. Set `SIGHTLINE_SSH_TERMINAL_IDLE_TIMEOUT_MS` to change the idle timeout (up to 3600000 ms). The hostname lookup for a computer times out after 3 seconds and falls back to the saved IP. Set `SIGHTLINE_SSH_HOSTNAME_LOOKUP_TIMEOUT_MS` to change this timeout (100 to 15000 ms). Sightline records connect and disconnect events in the asset activity, with the user, discovery profile and disconnect reason.

The **Network Tools** page also has **SSH terminal** and **Telnet terminal** buttons. Each asks for an IP address or host name, then opens the same embedded shell. The SSH session uses a saved SSH credential profile: the profile linked to a matching asset, then a profile whose host hint matches the host, then the only saved SSH profile. When more than one SSH profile is saved, the dialog lets you pick one; the default matches the host automatically. The Telnet session also asks for an optional port (default 23). Telnet has no encryption, and the device asks for sign-in inside the shell. Users need the edit assets permission to use these buttons.

### Pending restart

For Windows assets, Sightline checks common restart flags during WMI collection. The Assets page has a **Category** filter for device groups such as Computers, Network equipment, Printers, IoT and sensors, Storage and Unclassified. Each asset page shows its category in **Ownership & context** and lets you change it. Select **Manage categories** there to add a category, rename a category or delete an unused custom category. New assets start in the category for their device type. A later scan does not change a category that you set by hand. It also has a **Pending restart** filter and a **Restart** column to find computers that need a restart. The asset page shows if a restart is pending and marks it **Required** or **Optional**. **Required** means Windows Update or Windows servicing needs a restart, or a computer name or domain join change waits for a restart. **Optional** means only file replacement or removal operations wait for the next restart. The System profile card shows each reason and when Sightline ran the check. The check reads registry values only. It does not change the target.

### Temporary Windows scanner service

When a live scan includes Windows hosts and the WMI protocol, Sightline deploys a temporary local scanner to each selected Windows host. The scanner files are stored in the Sightline folder at `scripts/windows/scanner.ps1`, `scanner-bootstrap.ps1` and `scanner-service.cs`. The server sends them from the running Sightline instance. The scanner also reads the physical memory modules and the memory slot count. The asset page shows each slot, its capacity, and if the slot is in use or free. Empty slots use the slot count from `Win32_PhysicalMemoryArray`. If Windows does not return an empty slot label, Sightline uses `Slot <number>` for that slot. The scanner also reads Windows shares from `Win32_Share`. The asset page has a **Windows shares** section with each share name, folder path, description and type. The scanner reads installed printers from `Win32_Printer`. The asset page has an **Installed printers** section with each printer name, local or network type, port, driver, shared status, default status and state.

1. Sightline starts the bootstrap script on the target over DCOM/WMI. The WMI profile needs local administrator rights on the target.
2. The bootstrap script downloads the scanner and service host source from Sightline. It compiles the service host and creates a temporary Windows service named `SightlineScanner_<token>` with a manual start type.
3. The service runs the scanner as `LocalSystem`. The scanner reads Windows facts locally with CIM and reads installed applications from the Windows uninstall registry. It sends the JSON result to Sightline over HTTP. It needs network access from the target to the Sightline port (default TCP 3000).
4. The scanner deletes the temporary service and schedules removal of the scanner files and service host executable. The server also runs a cleanup command if the scanner fails or times out.
5. Sightline maps the result into the asset inventory. If the temporary scanner cannot run, the scan falls back to direct WMI queries for that host and logs a warning.
6. Sightline keeps one asset for a device with more than one IPv4 address. The scanner collects all enabled network adapters. The asset keeps the first IP address as the primary address and shows the other IP configurations in the **Network & services** section.

By default, the callback URL uses the local IPv4 address that routes to the target plus the Sightline port. To use a different address or reverse proxy, set `SIGHTLINE_SCANNER_CALLBACK_URL`, for example `http://sightline.lan:3000`. To change the scanner wait timeout, set `SIGHTLINE_SCANNER_TIMEOUT_MS` (default `60000`). Allow inbound TCP 3000 in Windows Firewall on the Sightline host so targets can post results back. When the scan finishes, inspect the target for leftover `SightlineScanner_*` services or `C:\ProgramData\Sightline\Scanner` files if the network callback failed.

### If a WMI test fails

- **Access denied (0x80070005):** The target answered, but it refused the WMI logon. Check the profile username and password. For a local account on the target, enter the target computer name as the domain (for example `TARGETPC\user`). The account needs local administrator rights on the target. On a workgroup PC, Remote UAC can block local accounts. Set `LocalAccountTokenFilterPolicy` to `1` on the target, or use a domain account. If the target is the Sightline PC itself, scan its local IPv4 address. Sightline then reads local CIM data directly without DCOM.
- **Firewall or RPC error:** On the target, enable the built-in **Windows Management Instrumentation (WMI-In)** inbound rule for the network profile. WMI uses TCP port 135 and the dynamic port range (49152–65535 on current Windows).
- **Account rights:** Use an account that is a local administrator on the target, or one with WMI and DCOM rights. For a domain account, enter the domain. For a local account on the target, enter the target computer name as the domain.
- **Checks:** In PowerShell on the Sightline host, run `Test-NetConnection <target> -Port 135`. Confirm the target WMI service (`Winmgmt`) runs. Check the profile username, domain and password. Run the WMI test again. Read the error text in the test result or scan log.
- **Scan the Sightline PC:** If the target IP is an adapter address on the Sightline PC, Sightline skips DCOM and the temporary service and reads local CIM data with its own account. Run Sightline as Administrator if the local query fails.

### Smoke test

After `npm install` and `npm run build`, run this in PowerShell from the Sightline folder:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\windows\smoke-test.ps1
```

The script starts `npm start` on a free port with a temporary database. It checks the first-run setup screen, checks that `/api/health` answers without sign-in, creates a temporary administrator, checks `/api/health` and `/api/credentials` as that administrator, and runs local `Get-CimInstance` queries for `Win32_OperatingSystem` and `Win32_ComputerSystem.UserName`. It then checks that the collected logged-on user appears in an asset profile and the CSV export. It also runs the updater smoke test described below. Then it stops the test server and deletes the temporary database. A successful run prints `Smoke test passed.`

The local query checks the WMI service on the laptop. To test a remote host, add a real WMI profile in Integrations and use the profile test. To check the normal start command, run `npm start` in PowerShell and again in cmd, then open http://localhost:3000.

To check only the updater reload behavior, run:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\windows\smoke-test-updater.ps1
```

The updater smoke test creates a temporary Git repository and remote, copies `auto-update.ps1` into it, and pushes a commit that changes only `auto-update.ps1`. It makes a local `package.json` edit in `allowScripts` and checks that the updater restores the file, pulls the change, logs the reload, and starts a new worker from disk. Then it makes a local `package.json` edit outside `allowScripts` and pushes a remote `package.json` change. It checks that the updater does not pull the new commit and logs the failed update check. The test checks that the supervisor starts only once and stays alive. A successful run prints `Updater smoke test passed.`

To check asset system profile and network service editing, run:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\windows\smoke-test-asset-editing.ps1
```

The script starts Sightline on a free port with a temporary database, runs a demo scan, and edits the asset system profile and network services. It then simulates a later scan with different values. It checks that the manual profile values and services stay in place, that the pending change shows both service lists, and that keeping the manual value clears the pending service change. A successful run prints `Asset editing smoke test passed.`

To check the temporary Windows scanner service, open PowerShell as Administrator and run:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\windows\smoke-test-scanner.ps1
```

The script prompts for the password of the current Windows account. Pass `-WmiUsername 'DOMAIN\user'` or `-WmiUsername '.\user'` to use another local administrator account. It starts Sightline on a free port with a temporary database and a short command timeout (default 10 seconds; pass `-CommandTimeoutSeconds` to change it). It creates a local WMI profile, runs a live WMI scan against `127.0.0.1`, and checks that the temporary scanner service returns local Windows facts with the `local-scanner` tag. It then checks that the asset has all local IPv4 configurations, runs a second scan, and checks that Sightline keeps one asset. It also checks that the logged-on user and installed applications appear in the asset data and the CSV export. It also searches assets for an installed application and checks that the scan found the asset. Next, it uses the asset's saved WMI discovery credential to run commands through the Windows command runner. It runs `[System.Security.Principal.WindowsIdentity]::GetCurrent().Name` in PowerShell and `whoami` in Command Prompt, and checks that each run returns output under the discovery account. It then runs a sleeping PowerShell command and a ping Command Prompt command, and checks that both time out with no exit code. After each run it checks that no new item remains in `C:\ProgramData\Sightline\Command` and no new `Sightline*` service exists. It also waits and checks that the new `SightlineScanner_*` service and the new folder in `C:\ProgramData\Sightline\Scanner` are gone. A successful run prints `Scanner and command runner smoke test passed.`

To find computers with a specific app, type the app name in the top search box. Each app name on the asset page also links to that search. CSV export uses the same search filter.

## Automatic updates on Windows

Sightline can update itself from the public GitHub repo `robsiefken/sightline`. Freebuff pushes changes to the repo. A Windows scheduled task on the laptop checks the repo every 5 minutes. When a new commit arrives, it runs `npm ci`, builds the UI and restarts Sightline.

Install Git and Node.js 24 or newer first. In PowerShell, install Git with:

```powershell
winget install --id Git.Git -e --source winget
```

Download Node.js from https://nodejs.org/en/download. Open a new PowerShell window after the installs.

1. In a normal PowerShell window, clone the repo once. If the folder already exists from an earlier install, skip this step and go to step 2.

```powershell
git clone https://github.com/robsiefken/sightline.git "$env:USERPROFILE\Sightline"
```

2. Open PowerShell as Administrator and run the installer:

```powershell
powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\Sightline\scripts\windows\install-windows.ps1"
```

The installer creates the scheduled task `SightlineAutoUpdate`. It starts Sightline at logon, checks for updates every 5 minutes, and restarts it after a new build. Pass `-InstallDir` or `-Port` to use a different folder or port.

### Restart the updater task

The scheduled task runs `scripts\windows\auto-update.ps1` as a small supervisor. After each pull, the worker checks the hash of `auto-update.ps1`. When a new commit changes the script, the worker stops before it runs a build or health check. The supervisor then loads the new script from disk and starts a fresh worker. Future updater fixes do not need a task restart, and the old health-check loop does not keep running.

The updater health check calls `/api/health` without signing in. That endpoint returns a small heartbeat without sign-in and full details only after sign-in. An older running updater script also uses `/api/health`, so it keeps working after a sign-in update without a task restart.

If the task is not running, open PowerShell as Administrator and run:

```powershell
Stop-ScheduledTask -TaskName SightlineAutoUpdate -ErrorAction SilentlyContinue
Start-ScheduledTask -TaskName SightlineAutoUpdate
```

The task then loads the new script. The database and saved data do not change.

Each update check logs `Checking GitHub for updates.` before it contacts GitHub. Git network commands stop after a timeout and log the failure, so a bad connection cannot freeze the updater. If the log stops after `Updater started.` with no newer line, stop the task, run `git -C "$env:USERPROFILE\Sightline" pull --ff-only` once in PowerShell to get the current updater script, then start the task again. Change the folder path if you installed Sightline in a different folder.

Logs are in the install folder: `logs\updater.log`, `logs\build.log`, `logs\app.log` and `logs\app-error.log`. Do not edit files in the install folder directly. Local changes block `git pull`. Make changes through Freebuff and the GitHub repo.

If `package.json` has local edits only in `allowScripts` from `npm install-scripts approve`, the updater restores `package.json` from the current commit before it pulls. The next update then arrives without a manual Git command. Local edits outside `allowScripts` still block the pull, and the log reports the failure.

### Push updates from Freebuff

Future Freebuff chats should push code changes to the `main` branch of `robsiefken/sightline`. Run `npm run build` and `npm test` first. Use the connected GitHub account `robsiefken`. If Git has no push credentials, add a temporary SSH key with write access through the GitHub connection, push the commit, then delete the key. Do not commit `data/`, `logs/`, `.sightline/` or `.env`.

### Stop automatic updates

In PowerShell as Administrator, stop the scheduled task and remove it:

```powershell
Stop-ScheduledTask -TaskName SightlineAutoUpdate -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName SightlineAutoUpdate -Confirm:$false
```

This stops automatic updates and removes the scheduled task. The app and its data stay in place.

### Remove Sightline from Windows

Stop the running app if it is still active:

```powershell
$pidFile = "$env:USERPROFILE\Sightline\.sightline\sightline.pid"
if (Test-Path $pidFile) { taskkill.exe /PID (Get-Content $pidFile | Select-Object -First 1) /T /F }
```

Remove the install folder. This deletes the database, saved credentials and logs:

```powershell
Remove-Item "$env:USERPROFILE\Sightline" -Recurse -Force
```

If you installed to another folder, change the paths above.

## Tests

Run the API tests with:

```bash
npm test
```

The tests start a separate Sightline server on a free port with a temporary database and test key. They do not touch `data/` or send traffic to real devices.

They cover first-run setup, sign-in and logout, users, roles, permission checks, scan target validation and a demo scan, secret encryption and redaction, sample credential and cloud errors, schedules, findings, and CSV and JSON exports.

### Windows runner test

The GitHub Actions workflow `.github/workflows/windows-tests.yml` runs two tests on a Windows runner. `tests/windows-pending-restart.test.ps1` loads `Get-PendingRestart` from `scripts/windows/scanner.ps1` and checks the local scanner classification. `tests/windows-wmi-pending-restart.test.ps1` loads `Get-PendingRestart` from `server/collectors/wmi.ts` and checks the remote CIM session path with mock `Invoke-CimMethod` replies. Both tests check the required and optional restart classification. To run them locally on Windows:

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File .\tests\windows-pending-restart.test.ps1
pwsh -NoProfile -ExecutionPolicy Bypass -File .\tests\windows-wmi-pending-restart.test.ps1
```

The tests use a mock registry state or mock WMI replies, so they do not change Windows registry keys, change WMI data or request a real restart.

## Environment variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `3000` | Port for the production server. In `npm run dev`, leave `PORT` unset: the Vite proxy points to port 3000. |
| `SIGHTLINE_DATA_DIR` | `./data` | Folder for the SQLite database and the key file. |
| `SIGHTLINE_ENCRYPTION_KEY` | (none) | Key that encrypts saved credentials and cloud secrets with AES-256-GCM. Use 64 hex characters for a 256-bit key. Other text is hashed with SHA-256 to make a key. If you do not set it, Sightline creates `data/.secret.key` on first start. |
| `SIGHTLINE_BRAVE_SEARCH_API_KEY` | (none) | Optional Brave Search API key. When set, Sightline looks up device profile images with Brave Image Search first. Without the key, it uses Openverse and then Wikimedia Commons. |
| `SIGHTLINE_DEVICE_IMAGE_FAILURE_TTL_MS` | `600000` | How long Sightline remembers a failed device image lookup for an asset. Page views in that time do not search again. |
| `SIGHTLINE_ASSET_PING_INTERVAL_MS` | `4920000` | How often the background asset ping sweep runs, in milliseconds. The default is 82 minutes. Tests can set a small value. |

Keep the same key for the life of the database. If the key changes, saved secrets cannot be read.

Example:

```bash
PORT=8080 SIGHTLINE_DATA_DIR=/var/lib/sightline npm start
```

## Live-scan safety limits

- Live scans and scheduled live scans accept an IPv4 address, an IPv4 range or CIDR block, or a hostname or FQDN. Demo scans also accept these targets.
- Sightline resolves a hostname with DNS and uses only its IPv4 addresses. The name must resolve. If the scan is live, every resolved address must be inside the allowed private ranges. Sightline resolves the name again when the scan starts and checks each address again. A DNS failure or public address stops the scan with a clear error.
- Targets and resolved addresses must be inside these ranges: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `127.0.0.0/8` or `169.254.0.0/16`. Public addresses are rejected.
- Sightline sends read-only inventory queries. Windows scans temporarily install a local scanner service on the target, return data, then remove the service and its files. If the temporary scanner cannot run, Sightline falls back to direct WMI queries. The Windows command runner is the only feature that runs user-entered commands on a target. It uses a temporary agent and the discovery account, and only users with edit assets permission can use it.
- Demo lab mode sends no packets. It creates synthetic results and accepts any IPv4 target.

## Enable WMI on Linux with Impacket

On Windows, Sightline uses PowerShell `Get-CimInstance` and needs no extra install. On Linux and macOS, run this command once in the Sightline folder:

```bash
npm run setup:wmi
```

The script creates an isolated Python environment in `.sightline/impacket-venv` and installs Impacket there. It needs Python 3 with the `venv` module. On Debian or Ubuntu, install `python3-venv` if the script asks for it. Sightline finds this environment automatically, with no change to `PATH`.

You can also run `bash scripts/setup-wmi.sh` directly. Reload the Integrations page after the script finishes. WMI is ready when Sightline finds Impacket and you add a WMI credential profile. Then select the **WMI** protocol and that profile for a scan. The account needs rights to query Windows Management Instrumentation on each target.

Sightline also finds Impacket scripts on `PATH` (`impacket-wmiexec`, `wmiexec.py` or `impacket-wmiexec.py`). If you prefer pipx, run `pipx install impacket` and make sure `~/.local/bin` is on `PATH`.
