# DFIR SOC lab

Wazuh detects the cases below. Shuffle receives those alerts and runs the playbook. The playbook asks MISP about the IP or file hash, then opens a case and an alert in DFIR-IRIS. The playbook does not disable accounts or isolate hosts. It records a recommended action for an analyst.

## Report

| Section | Document |
|---|---|
| Introduction | [docs/01-introduction.md](docs/01-introduction.md) |
| Problem statement | [docs/02-problem-statement.md](docs/02-problem-statement.md) |
| Methodology | [docs/03-methodology.md](docs/03-methodology.md) |
| Architecture | [docs/04-architecture.md](docs/04-architecture.md) |
| Implementation | [docs/05-implementation.md](docs/05-implementation.md) |
| Results | [docs/06-results.md](docs/06-results.md) |
| Conclusion | [docs/07-conclusion.md](docs/07-conclusion.md) |

The index of those sections is [PROJECT.md](PROJECT.md).

## Repository sections

| Section | Path |
|---|---|
| Wazuh detection | `wazuh/` |
| Shuffle orchestration | `src/dfir_soc/playbook.py`, `src/dfir_soc/webhook.py` |
| MISP enrichment | `misp/` |
| DFIR-IRIS cases | `src/dfir_soc/clients.py` |
| Lab stories | `lab/` |
| Checks | `tests/` |

The login stories are synthetic `dfir-lab:` log lines. The file stories use the SHA-256 of the standard EICAR antivirus test file (`275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f`). The project does not store the EICAR file itself.

## Use cases

| Rule | What Wazuh reports |
|---|---|
| 100101 | Impossible travel: the same user succeeds from two countries within an hour, faster than 800 km/h |
| 100202 | Five or more failures for one account, then a success |
| 100301 | Failures from one IP, then a success from a different IP |
| 100401 | Failed VPN login, then a success from a new source |
| 100501 | Failed login, then a success from a country outside that user's home list |
| 100601 | EICAR test file executed |
| 100701 | EICAR test file written to disk |
| 100801 | EICAR test file copied to a persistence location such as Startup |

Home countries are in `wazuh/lists/home-countries.csv`.

## Check the detections

```bash
python -m pip install -r requirements.txt
python -m pytest
python lab/demo.py
```

`lab/demo.py` prints the log lines and the IRIS case id each story would open.

## Playbook webhook

Shuffle posts the Wazuh alert JSON to `POST /v1/playbook`. Copy `.env.example` to `.env` and set the IRIS and MISP values when those services are up. Leave them empty to plan the case without sending it.

```bash
docker compose up
```

The webhook listens on `http://127.0.0.1:8088`. `GET /health` returns `{"status":"ok"}`.

## Install the platforms

You need git, openssl and Docker with Compose 2.24.4 or newer, on Linux, macOS, or Windows inside WSL2. Give Docker about 6 GB of RAM for `core` or 16 GB for `full`.

```bash
./install.sh core     # Wazuh 4.14.10 and the playbook
./install.sh full     # core plus Shuffle, DFIR-IRIS v2.4.29 and MISP
./install.sh send     # send the lab stories to Wazuh and list the alerts
```

The script downloads the platforms into `platforms/`, creates certificates, passwords and API keys, moves the clashing ports, and joins the containers to one Docker network called `dfir-lab`. The files in `deploy/` hold the changes to each platform. Every port listens on this computer only. `./install.sh creds` prints the logins and `./install.sh stop` stops the lab.

| Platform | Address |
|---|---|
| Wazuh | https://localhost |
| Shuffle | http://localhost:3001 |
| DFIR-IRIS | https://localhost:8443 |
| MISP | http://localhost:8081 |

### Monitor another computer

Run the platforms on one computer and a Wazuh agent on the one you want to watch:

```bash
./install.sh agents        # open ports 1514 and 1515, print the Windows agent commands
./install.sh agents list   # show which agents are connected
```

Agents need the enrollment password that the command prints. The monitored computer opens the connection, so it must be able to reach the server's address. 
Wazuh's built-in rules cover the agent's events. `wazuh/rules/dfir-windows-rules.xml` adds the lab detections that real Windows data supports:

| Rule | Lab rule | What it reports |
|---|---|---|
| 100212 | 100202 | Five failed logons for one account within five minutes, then a success |
| 100312 | 100301 | Three failed logons, then a remote success from another address |
| 100712 | 100701 | The EICAR test file written to `C:\dfir-lab` or a user's Downloads folder |
| 100812 | 100801 | The EICAR test file written to a Startup folder |

The other four have no Windows version. A logon event on a private network has no country (100101, 100501), a VPN gateway is a separate log source (100401), and 64-bit Windows cannot run the EICAR file (100601).

Try the logon rule: enter a wrong password five times in Remote Desktop, then the right one. An account lockout policy may lock the account first. In the Wazuh dashboard, search for `rule.groups: dfir_lab`.

Try the file rule on the monitored computer, in PowerShell as Administrator. Windows Defender removes EICAR at once, so this excludes one folder for the test:

```powershell
New-Item -ItemType Directory -Force C:\dfir-lab
Restart-Service WazuhSvc
Add-MpPreference -ExclusionPath C:\dfir-lab
```

Wait about five minutes for the first file scan to finish. Save the 68-character test string from [eicar.org](https://www.eicar.org/download-anti-malware-testfile/) as `C:\dfir-lab\eicar.com`, check for the alert, then clean up:

```powershell
Remove-Item C:\dfir-lab\eicar.com
Remove-MpPreference -ExclusionPath C:\dfir-lab
```

### Connect Shuffle

This part is done by hand in Shuffle after `./install.sh full`:

1. Create a workflow, add a Webhook trigger, start it, and copy its URL.
2. Add an HTTP app: POST to `http://playbook:8088/v1/playbook`, body `$exec`, headers `Content-Type: application/json` and `X-Lab-Token: <token>`. `./install.sh creds` prints the token.
3. Save the workflow, then point Wazuh at it:

```bash
./install.sh shuffle '<webhook URL>'
```

The playbook uses `POST /manage/cases/add` and `POST /alerts/add` in IRIS, and `POST /attributes/restSearch` in MISP. If IRIS rejects an id, change `IRIS_CLASSIFICATION_ID`, `IRIS_SEVERITY_ID` or `IRIS_ALERT_STATUS_ID` in `.env`. `LAB_TLS_INSECURE=1` accepts IRIS's self-signed certificate; do not use it outside an isolated lab.

## Log shape

```text
dfir-lab: action=login result=failure user=alice srcip=203.0.113.10 country=DE service=ssh sha256=- path=-
dfir-lab: action=file result=execute user=bob srcip=10.0.0.20 country=DE service=sysmon sha256=275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f path=temp/sample.com
```

`service` is `ssh`, `rdp`, `windows`, `vpn`, or `sysmon`. File results are `execute`, `create`, or `persist`.
