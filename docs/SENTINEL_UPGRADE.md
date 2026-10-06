# Sentinel IDS: accounts, live response and PDF reporting

The earlier Sentinel layout and report template in the dissertation workspace provided
the navy/cyan branding, navigation structure and report header. The current implementation
keeps the six trained real-data models and their measured results.

## First run

1. Start `dashboard.bat`.
2. Create the first owner using your name, email and a password of 12-128 characters.
   There is no preset production account or password.
3. Open **Users and access** to invite admins/owners or approve analyst registrations.
4. Other users can sign up using their role and email-bound invitation. Public analyst
   sign-ups remain pending until approved.

| Capability | Owner | Admin | Analyst |
|---|---|---|---|
| Research, traffic analysis, SHAP, PDFs | Yes | Yes | Yes |
| View live telemetry and response history | Yes | Yes | Yes |
| Start/stop capture and request IP blocks | Yes | Yes | No |
| Invite accounts, approve users, change roles | Yes | No | No |
| View account audit trail | Yes | No | No |

Role and status checks happen in the storage/service layer, not just in hidden buttons.
Changing a user's role/status revokes that user's existing sessions. The last active
owner cannot be disabled/demoted. Passwords use per-user salts and PBKDF2-HMAC-SHA256
with 600,000 iterations. Random session tokens are stored only as hashes, expire after
eight hours and are never accepted from a client-supplied role. Five failed login
attempts trigger a 15-minute email-specific cooldown. Invitations last 48 hours and
are bound to the invited email and role. Audit records exclude passwords and tokens.

Accounts are local SQLite identities. The app binds to 127.0.0.1 by default and uses
Streamlit XSRF protection. This is not configured for public hosting or external SSO.
Keep project/runtime file access restricted to trusted Windows users. Browser refresh
may require signing in again because identities are held in the Streamlit session.

## Windows live monitoring and blocking

1. Double-click **run_live_admin.bat** and approve the Windows UAC prompt.
2. Sign in as an owner/admin and open **Live monitor and response**.
3. Choose a Windows IPv4 interface and request packet capture.
4. Inspect the remote IP, prediction and anomaly score. Request a block with a reason
   and duration only after reviewing the address.
5. Watch the request state: queued, running, applied, or failed. A failed request does
   not count as a block. Applied status requires verified inbound and outbound rules.
6. Remove rules using the unblock control. Emergency cleanup is available through
   **remove_sentinel_blocks.bat**, which touches only this project's managed blocks.

The dashboard stays unprivileged; an administrator-run agent owns capture and firewall
operations. It uses native Windows IPv4 raw capture, with no extra packet driver.
TCP/UDP packet headers are aggregated into bounded five-second flow windows and scored
with the real CIC-IDS2017 Random Forest + Isolation Forest bundle. The feature adapter
is experimental and differs from full CICFlowMeter extraction. It is not validation
of deployment detection accuracy. There is no unattended automatic blocking based on
the current weak held-out attack results.

Blocking targets a single IPv4 or IPv6 remote address in both directions on this host.
It affects subsequent traffic, not packets already received, and does not protect
every device on a network. Loopback, multicast, unspecified/broadcast addresses, local
interfaces and default gateways are protected. Requests need a current privileged
session and expire if still queued after ten minutes. The agent rechecks authorization.

Block expiration runs while the agent remains active. If the agent stops, Windows rules
can persist past their intended expiry; use the cleanup launcher if needed. The agent
log is `runtime/agent.log`; authenticated account/response state is in
`runtime/sentinel.sqlite3`. Avoid starting a second agent for the same project.

## PDF reports

Generate branded PDFs from Research models, Upload and analyze, or PDF reports.
Reports contain measured model comparisons, optional SHAP feature contributions,
classified flows, source types and response states. They are saved in `outputs/reports`
and offered as downloads. Report generation is audited. Predictions are model outputs,
not ground truth. Confidence fields are labelled as classifier probabilities, and
unknown flags are not claimed to establish a zero-day attack.

## Verification

Run `.venv\Scripts\python.exe -m pytest tests -q`. Tests cover local authentication,
privilege escalation, pending/invited registration, session expiry/revocation, role
permissions, role-specific pages, parser/flow calculations, report readability and
firewall state transitions using a fake firewall adapter. Real OS enforcement requires
Windows UAC elevation; simulated adapter tests are not proof of packet dropping.

References:
- https://learn.microsoft.com/en-us/powershell/module/netsecurity/new-netfirewallrule
- https://learn.microsoft.com/en-us/windows/win32/winsock/sio-rcvall
- https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
