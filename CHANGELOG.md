# Agent changelog

## 2.16.12.2026 (2026-12-16)

- software, Windows: fixed uninstall commands with spaces in the path and no quotes. The agent finds the program in the command and starts it without `cmd.exe`; the output and the exit code are in the history of the device (server 3.16.12.2026 or later)
- software, Windows: only `.bat` and `.cmd` uninstallers still run through `cmd.exe`; those with shell characters such as `&`, `|` or `%` in the path or the arguments are refused. Network paths, `cmd.exe` and PowerShell are not accepted as uninstallers
- software, Windows: MSI packages are always removed with `/X`, also when the registry has `/I`. `/qn` and `/norestart` are added unless the command has its own switches for them
- software, Windows: variables such as `%ProgramFiles%` are replaced with the values of the account that runs the uninstaller
- software, Windows: the software list also reports the quiet uninstall command
- the agent compiles for Windows on ARM64; there is no release build for it yet

## 1.16.12.2026 (2026-12-16)

- backup: encrypted upload (AES-256-GCM per block) when the policy asks for it (server 1.16.12.2026 or later). Missing blocks go through a limited local buffer, 512 MiB by default, and an interrupted upload continues from its last checkpoint once the whole source was read
- backup: new capture modes for a disk, a partition or selected files, through VSS on Windows, LVM, Btrfs, ZFS or a short freeze on Linux, and APFS snapshots on macOS
- recovery: files pushed from the server are restored into a chosen folder, with skip, overwrite or rename on conflicts. Links and paths outside the folder are refused. Names with ":" or "\" work on Linux and macOS; Windows refuses them
- recovery: new offline client `ulrmm-recovery` for recovery media. It compares blocks before writing, waits while the backup key is locked and retries after network errors
- drivers: signed driver packages with a local check, rollback and a watchdog after the restart. The Windows driver is source only and not signed
- recovery and driver downloads no longer end at the request timeout; they stop after 2 minutes without data
- ending a process also ends its child processes reliably

## 1.14.12.2026 (2026-12-14)

- native backup: parallel upload when the server offers it (server 1.14.12.2026 or later). One reader feeds up to 4 workers that hash and compress (2 at background priority); the server is asked in batches which blocks it already holds, and the missing ones go out over several upload streams at once. The server sets the number of streams, the blocks held in memory and the batch size; the reader waits when that many blocks are not attached yet, so memory stays bounded. A block is attached only after its upload was accepted
- native backup: older servers, points in internal network mode and a server whose upload service does not answer keep the serial upload, unchanged; the run log says why when the reason is not an older server
- native backup: the parallel upload compresses zstd with the level of the backup settings (0 means 3); the serial upload keeps level 3
- native backup: the run report of a parallel upload carries the time spent per stage (read, hash and compress, lookup, upload, reader waiting, bandwidth limit) and the number of workers and streams. All streams share the bandwidth limit, and time spent waiting for it does not count against the request timeout
- native backup: a run that ends starts again at the first block with a new snapshot; blocks the server already holds are found and not sent again

## 1.06.12.2026 (2026-12-06)

- Linux, macOS: Mesh repair registers the Mesh service again when the Mesh agent binary is still there but its service is gone, as after the old agent was removed during a migration; the device keeps its Mesh identity. Before, the repair ended with "mesh agent not installed". On TrueNAS it writes its unit again. A missing binary is still reported as not installed

## 1.28.11.2026 (2026-11-28)

- native backup, Windows: new method without a staging disk. The agent takes one VSS snapshot of the system disk and the selected volumes, reads the used clusters of the NTFS volumes and streams them on the block grid with zstd; free clusters and, by default, the paging and hibernation files are sent as empty ranges
- native backup, Windows: reports disks, partitions and volumes with kind and reason, and the readiness checks for the VSS services, shadow storage, BitLocker and the Windows build; automatic setup `safe` sets missing or too small shadow storage
- native backup, Windows: hashes 32 files that the server chose from the snapshot's file table for the server's file check; compressed (WOF) and EFS files are never chosen
- native backup, Windows: a cancel ends the run within seconds in every phase and removes the snapshot; after the last byte of the stream the snapshot is completed, not aborted
- native backup, Linux: live backup of devices without UEFI (BIOS with MBR or GPT, firmware boot); the boot area and raw boot partitions go into the point
- native backup, Linux: an MBR disk needs a disk signature to be ready; the reserve for the backup partition table is counted only for GPT
- fixed: at a service stop during a backup the agent sent progress reports after the final report of the run, which could add a second hook result row (since 1.24.11.2026)
- fixed: after a cancelled run the next poll came after 10 minutes instead of 5
- new dependencies: www.velocidex.com/golang/go-ntfs 0.2.1; github.com/klauspost/compress is now a direct dependency

## 1.24.11.2026 (2026-11-24)

- native backup: fetches its backup settings over the sealed channel, checks them and acknowledges each version; a refused version keeps the previous settings with automatic setup off and is checked again on each poll
- native backup: a settings version whose sealed answer the agent cannot verify (enrolment key of another server, unsealed answer) is reported as refused with the reason instead of staying pending; the fetch is tried again with a growing wait of up to 6 hours, and at once after a wake-up from the server whose seal verifies again
- native backup: reports readiness checks; on Windows automatic setup `safe` or `all` sets a disabled VSS or swprv service to Manual, on Linux missing tools are reported with the install command of the package manager found
- native backup: runs hooks before and after the backup and the snapshot as root or SYSTEM; after a cancel the before hooks that have not started are skipped, the after hooks always run; at a service stop the agent waits 6 seconds for them and reports the run within 3 more seconds, and the script of a hook still running then is left running. A hook whose script does not match its approved hash is not run and is reported as failed
- native backup: reports step, progress, log and warnings every 5 seconds and stops a run on cancel from the dashboard
- native backup: pauses on network loss and on battery up to the pause limit, waits for AC power before a backup when set, limits the upload by weekly bandwidth rules, keeps the device awake during a run, checks SMART before the backup and reports agent start and AC power events
- native backup: checks up to 16 blocks per request against the stored ones before it uploads the missing ones
- native backup, Linux: with priority background the file reader runs at nice 10; it ends when the agent process ends

### Changes in behaviour

- from a server that sends backup settings, imaging answers are accepted only sealed; after a rollback to an older server the agent accepts its grants again 24 hours after the last answer of the newer server, or at once after a service restart

## 2.23.11.2026 (2026-11-23)

- native backup, Linux: live backup without a reboot; the system volumes and the extra volumes picked on the server are read file by file and streamed on the block grid, so unchanged data is not sent again
- native backup, Linux: the agent reports its volumes with kind and reason; a live point is restored with the recovery helper, not by the agent

## 1.23.11.2026 (2026-11-23)

- native backup, Linux: mounts on other disks, network shares and swap on other disks are left out of the system disk image and listed as not included instead of blocking the backup; `/`, a separate `/boot` and the EFI partition must be on the system disk

## 1.22.11.2026 (2026-11-22)

- native backup: reports what Windows, Linux and macOS support, uploads scoped blocks and fetches recovery artifacts
- native backup: uploads and recovery downloads retry temporary errors, and a stopped download continues on the next run; failed polls back off up to 6 hours; a Windows staging set left by a stopped or failed backup is cleared; macOS mounts its backup disk again after an interrupted capture; an agent update waits while a capture runs
- native backup: a hung disk tool on macOS or Windows times out instead of stopping backups and agent updates for good; a download does not continue from a partial file that another user can write; a Windows staging set left by an interrupted cleanup is cleared
- native backup: Linux accepts stock Debian and Ubuntu fstab files (by-uuid links, labels, swap files, noauto drives); a label several partitions share is refused only where fstab uses it
- native backup: Windows archives start large files on the server's block grid, so the next backup stores only what changed
- imaging-fetch: a refusal shows the server's reason; "run the same command again" is shown only after network or server errors

## 2.20.11.2026 (2026-11-20)

- self-repair: a repair downloads and stages its files under names of its own, so two repairs at the same moment no longer overwrite each other's files; files left by an interrupted repair are removed at service start

## 1.20.11.2026 (2026-11-20)

- check results stop retrying after 10 minutes, including time spent suspended
- Windows: NSIS builds the installer. The Inno Setup fallback was removed

## 3.14.11.2026 (2026-11-14)

- Mesh repair reports to the server whether it worked, and the reason when it did not
- Linux, macOS, FreeBSD: Mesh repair reports a missing Mesh agent instead of success

## 2.14.11.2026 (2026-11-14)

- check results carry an id that stays the same when the result is sent again, so the server stores a resent result only once. A result is sent again after a timeout, a connection error or a server error (5xx), up to four tries; after any other error answer it is sent once and logged
- Windows: a script check with a timeout above 540 seconds runs to its own timeout, up to 3480 seconds. While it runs the check run is held, and a check run forced from the dashboard answers busy. A check run ends itself, with every process it started, when its time is up: 600 seconds, or the longest script check timeout plus 90 seconds when that is longer
- Linux, macOS, FreeBSD: closing a terminal hangs up the shell's background jobs as closing an SSH session does: an ordinary background job ends, a job started with nohup keeps running. Background jobs that kept running after a closed terminal before now end with it
- Windows: the Defender process exclusion for the setup's temporary folder that the earlier PowerShell bootstrap left behind is removed at service start, and the agent log says whether it is gone; other exclusions are not touched
- Windows Update policy: giving control back removes the values the agent set instead of writing 0, so Windows treats the policy as not configured again; values a policy or the user changed since then stay
- Windows setup: a setup built without a brand URL writes no URL values to the uninstall entry and removes those an earlier setup wrote

## 1.14.11.2026 (2026-11-14)

- Windows: the installer is built with NSIS. It takes the same switches (/VERYSILENT, /SILENT, /SUPPRESSMSGBOXES, /NORESTART, /LOG=), keeps the file names and the entry in "Apps & features", and updates an existing installation in place. It needs Windows 10 or newer; the uninstaller removes only the program directory. build/setup.iss stays as the fallback packer for one release
- Windows: side files that a stopped setup left in the program directory are removed by the update cleanup
- Windows uninstall (Inno Setup): the self-heal task and the service are stopped and removed after the confirmation, before the files are deleted; the setup needs Windows 10 or newer
- integrity manifest: a failed download is tried again after 10 minutes instead of at the next 6 hour round; only one download runs at a time
- tar.gz archives are unpacked with the same size and entry limits as zip archives
- check results are sent again when the server cannot be reached or answers 502 or 503; other errors are sent once and logged, so the server records no second history row
- the check run has one 600 second budget; on Windows script checks end at 540 seconds with their timeout result instead of being killed together with the run
- hardware health is collected in stages: when the time runs out the finished stages are kept and "collection timed out" is reported; smartctl reads up to four disks at once; NVMe controllers without a device node (container guests) are skipped, and the NVMe temperature warning no longer marks the disk as failing
- hosts with more than 32 mounts report the 32 with the shortest paths
- keep awake: when restoring the lid and sleep settings fails, the saved values are kept and the restore is tried again every 5 minutes
- macOS and FreeBSD self-heal: the service counts as missing only when launchd or rc says so; a status query that times out leaves the service alone
- Windows: scheduled tasks are looked up by name in the root folder only, without reading other tasks
- Windows: command output is decoded with the system's OEM and ANSI code pages, double-byte code pages included; cmd scripts with non-ASCII characters run under code page 65001 (UTF-8), ASCII scripts are run unchanged
- Windows: resume from sleep is handled once instead of twice when a user wakes the device
- a command that runs into its timeout ends with all its child processes, including those that started their own session

## 1.13.11.2026 (2026-11-13)

- winget install: a package without an installer for all users no longer ends with a bare 0x8A150010. A package that installs per user only is installed for the signed-in user with that user's normal rights, and the result says so; without a signed-in user the result says that one has to sign in. A package whose installer declares no scope is installed once more without --scope. One 20 minute limit covers the whole sequence
- every winget run writes one line to agent.log: verb, package, system or user, exit code and duration
- Chocolatey: without a pinned script from the server, the public install script only runs when its Chocolatey Software signature is valid
- tasks report the first step that failed: a step that ends with an exit code and no error output no longer hides behind a later successful step. Tasks that passed only because their last step succeeded now show as failing
- Linux, macOS, FreeBSD: a check run requested while one is running answers busy instead of running every check twice
- NATS through an HTTP proxy works when the proxy URL has no port
- Windows: ending a process no longer takes along processes that only share a reused parent process id
- downloads of the agent, the updater and the install script are capped at 500 MB; an unknown request is answered at once instead of running into the server's timeout; the terminal session limit holds for simultaneous starts; unpacked archives never carry setuid, setgid or sticky bits
- CI runs the tests with the race detector

## 4.08.11.2026 (2026-11-08)

- app updates: every package gets its own 20 minute budget; the call budget only stops further packages from starting, and packages that never started are reported as "not started" (status not_started), not as failed; a package whose budget ran out is reported as "timed out, the installer may still finish; rescan" (status timed_out) so a finished installer is not shown as failed
- app updates: the exit code line carries a hint for the common cases (an application is in use, download failed, already installed); every winget run is logged with its context, exe, exit code and duration
- Windows: the Visual C++ runtime folder for winget as SYSTEM follows the architecture of the winget package, not of the agent build; on 64-bit Windows the x86 App Installer is never used
- app tool output over 4 MiB is cut and noted, a run that finished keeps its exit code instead of failing
- winget and chocolatey results are posted with retries like task results
- Windows Update: an update still installing when the time limit hits is left to the next scan instead of being reported failed and then ok
- task actions: joined output is capped like one step's output; with "keep going" an earlier failed step sets the task result when the last step passed
- heavy commands (scripts, raw commands, event log, software list, processes, WMI) run at most 16 at once
- zip extraction refuses archives over the size or entry limits
- self-heal files are written through unique temp names, so the service and the scheduled job never mix their writes
- system tools that leave a child holding the output pipe no longer block past their time limit

## 3.08.11.2026 (2026-11-08)

- Windows: a driver push that fails hard no longer stops all later driver pushes until the service restarts
- a disk whose usage query hangs answers "does not respond" at once to every later check, instead of after each check's own wait

## 2.08.11.2026 (2026-11-08)

- self-healing repairs a changed agent binary only when it is still changed on a run at least 10 minutes later; a run between an update and the new agent's start no longer puts the old binary back (seen with a build the server did not ship yet); a missing binary is still repaired at once
- a script that cannot be set up keeps its exit code in the result (85 setup failed, for example no signed-in user on Linux, 65 unsupported shell) instead of 1
- Linux: the agent unit gets the product's current description text

## 1.08.11.2026 (2026-11-08)

- macOS and FreeBSD: a reinstall removes the old agent only after the server accepted the installer token, so an expired token or no network keeps the old install; Windows still says "already installed" first
- command output without line breaks is kept in pieces and capped like other output; health and app tool output stays within its 4 MiB cap and reports "output too large" when cut
- Windows keep awake works on non-English Windows and on machines without a lid (powercfg /qh, values read without the localized labels); a failed lid change is rolled back
- a network mount that no longer answers stops only its own disk check ("does not respond") and is never asked twice at once; the other checks, the disk list and the state push go on
- Windows Update: a scan or install that hangs is given up after 30 min or 2 h, its open updates are reported as failed, and the next call says "windows update is busy" instead of waiting forever
- Windows: winget runs from the user's App Installer alias only when it is a real alias of the App Installer package, held open while it runs; anything else in that folder is ignored
- Windows: cmd commands keep the quotes of a quoted program with quoted arguments (cmd /S /C)
- Windows: PowerShell scripts are written with a UTF-8 BOM, so umlauts and other non-ASCII text come out right in Windows PowerShell 5.1
- Windows: run-as-user script files are created readable only by that user, SYSTEM and Administrators
- Linux, macOS, FreeBSD: run as user never runs as root
- the identity key is replaced only when it is unreadable for good; a keystore that fails once keeps it, and a rotation whose answer was lost is finished on the next start or heartbeat
- a new token pair that cannot be written is used anyway and written on the next heartbeat, so the server never sees the old refresh token again
- pin documents fetched outside the service are kept in memory only, so the service no longer reports its own pins as tampered
- Windows: state push and health use the WMI time limit, so a hung WMI service no longer piles up waiting calls; a WMI call that stays stuck shows up in the errors
- self-healing writes the heartbeat on wake and restarts a hung agent only after two stale checks; on Linux a systemctl without --value (systemd before 230) no longer counts as "service missing"
- Windows: the self-healing task runs on battery too, its reinstall runs detached with the protected work folder, and old self-heal installers are removed
- binary, config, key store, unit and state files are synced to disk before they replace the old ones
- package and SDIO downloads keep retrying while each try brings data; archives unpack only as far as the disk has room; a failed extract no longer leaves a progress loop behind
- Windows: a failed driver query no longer replaces the server's driver list with an empty one, and a refresh asked for during a running push is not lost
- Windows: a scheduled task is replaced in one call, so a definition the scheduler rejects keeps the old task; task start times in the daylight saving gap are accepted
- Windows: a service the check starts passes only once it runs
- Windows: Python is replaced only after the new one is unpacked
- Windows: the installer token file must be readable only by Administrators, SYSTEM and its owner, checked on the open file
- Windows: Remote Desktop is enabled through the firewall group id, which works on every language
- Linux: Docker bridges no longer push the real network cards out of the interface list; addresses like 10.127.0.5 are no longer taken for loopback
- container checks see every container, not only the first 128
- parsed tool output uses the C locale for messages and numbers
- gonutz/w32 is no longer a dependency

## 1.07.11.2026 (2026-11-07)

- macOS: reinstalling over an existing agent frees the keep awake hold first, so disablesleep does not stay on after the old agent directory is removed
- Windows: command output keeps stdout and adds stderr below it instead of showing stderr alone
- nushell and deno are installed only with a sha256 from the server; a custom runtime URL needs INSTALL_NUSHELL_SHA256 or INSTALL_DENO_SHA256 on the server
- log files under /var/log are opened one path component at a time without following links, so a directory swapped for a link after the check cannot lead outside /var/log
- agent log rotation never closes stderr when the log file cannot be reopened, and goes back to the file once it can
- idle detection skips a session that vanished between listing and query instead of failing; when every query fails the result stays unknown
- service start, stop and restart get their own time budget after the service listing, so slow units no longer report a false "timed out"
- package job downloads have a deadline (plan "deadline", by default the size at 64 KiB/s plus the run timeout, at most a day); a plan with command arguments only for the other OS is refused
- registry binary values given as a number list refuse entries above 255 instead of truncating them
- task results and package and driver job results are sent with the same four tries
- Windows: the logged-on user fallback no longer looks up admin rights, so a check-in makes no domain controller calls
- meshagent -nodeid gets 10 s per try instead of 60
- a winpty terminal that cannot get its process handle reports the error instead of closing silently
- removed unused Windows update, environment block, service wait and software list helpers; viper dropped from go.mod
- tests for the update revert, the keep awake release on reinstall, log open and rotation, package deadlines, result retries, registry bytes and the Windows terminal registry

## 2.03.11.2026 (2026-11-03)

- macOS: stay awake on power (keepawakeac). On AC power the Mac never sleeps, lid closed included; on battery it sleeps as usual. The setting is kept in keepawake.json and survives restarts, the power source is checked every 15 s
- unplugged with the lid closed, the Mac is put to sleep
- sleep from the dashboard frees every hold first and keeps stay awake on power off for 2 minutes; a failed sleep applies it again at once
- uninstall, from the dashboard or on the device (-m uninstall, Windows Apps), frees every hold first, so the lid settings go back
- keepawake.json is written through a temporary file and only when something changed

## 1.03.11.2026 (2026-11-03)

- a keep awake hold on macOS ends with the disablesleep value from before the hold, not always with 0

## 1.02.11.2026 (2026-11-02)

- built with Go 1.27.3, which fixes GO-2026-6809 in crypto/x509 certificate verification

## 2.01.11.2026 (2026-11-01)

- FreeBSD and TrueNAS CORE announce a shutdown or restart when rc.shutdown stops the agent, with the kind and user from the shutdown(8) line
- the cancel after a wake waits for the reconnect, a long sleep dropped it before
- macOS announces at once when the kernel says the system goes down and reads the log only otherwise; a loginwindow notice anyone could post no longer holds back a sleep notice

## 1.01.11.2026 (2026-11-01)

- the agent announces an orderly shutdown, restart or sleep to the server before the machine goes away (check-in mode agent-power) and takes it back with a cancel when it is cancelled or the machine is back
- Windows runs its service through its own handler with PRESHUTDOWN, tells restart from shutdown by System event 1074 (user, process, reason) and reports sleep and the Fast Startup shutdown through the suspend notification
- Linux follows logind PrepareForShutdown and PrepareForSleep from the real logind sender with a delay inhibitor and checks the systemd jobs at the stop signal; existing units get the stop order after the network and a 15 s stop timeout
- macOS follows the root-only loginwindow and power state notifications and reads launchd and shutdown(8) log lines at the stop signal; notices any user could post count only when the kernel confirms the shutdown
- reboot, shutdown and sleep sent from the server are announced before they run
- an announced shutdown or restart no longer counts as a manual service stop

## 1.31.10.2026 (2026-10-31)

- new mode -m licenses prints LICENSE.md NOTICE.md and THIRD_PARTY_NOTICES.md which are built into the agent
- the Windows installer puts these three files into the program folder
- the wire types in the shared package have new names and a new grouping while the json and msgpack format is unchanged across all 56 types with every encoder
- check results share one header type for id and agent_id
- the Windows Update code that reads severity installed and downloaded state is rewritten with the same behaviour
- .gitignore is rewritten with the same rules

## 2.29.10.2026 (2026-10-29)

- Windows agents repair a binary that does not match the server build by having the self-heal response name the sha256 of the agent exe inside the setup so the agent compares against that instead of the setup sha256, which fixes the issue where the integrity check reported a mismatch and never reinstalled, and the same comparison is now used when the service starts and in the scheduled self-heal check

## 1.29.10.2026 (2026-10-29)

- switch license to FSL-1.1-ALv2 with NOTICE.md and SPDX headers in all source files
- retain Apache-2.0 notice in agent/wua_windows.go from Google osconfig
- restructure code without changing behavior including service config, launchd plist builder, lookup tables, and helper functions
- write macOS LaunchDaemon plists with one key per line and have the self-healing job reload once after update
- rewrite README
- set Windows version resource to 1.29.10.2026

## 1.26.10.2026 (2026-10-26)

- Key store: the token pair, client key, uninstall code and identity seed are encrypted with one key per host (`kek1`). The key is sealed by the TPM through the Microsoft Platform Crypto Provider on Windows, with a DPAPI copy, or by DPAPI alone; on Linux by `systemd-creds` (TPM2 without PCR binding plus a host-key copy, or the host key), in the System keychain on macOS, otherwise in a root-only file. Existing values are converted at the first start; nothing is written in the clear once a key store exists. The key store is reported to the server and shown in the trust matrix
- When the key store cannot be opened, the agent opens the copy, reports it and seals the key again; without any copy it stops with the real reason instead of "not installed"
- Uninstall removes the key store (files, keychain item, TPM key and registry values); the Windows setup checks the uninstall code against a stored hash
- Self-check: at start and every 6 hours the agent compares its own binary with the server's signed build manifest and, on a mismatch, reports it and reinstalls the listed build once a day; it never installs an older build
- The API address, CA, pins, proxy and NATS settings are protected by a MAC kept by the service: a change made outside the agent is reported and the agent keeps the last values it verified
- Client certificates are renewed at the share of their lifetime the server's policy sets (renew_pct)

## 3.25.10.2026 (2026-10-25)

- Agent identity: the service makes one random seed at its first start (Windows: DPAPI of the service account, elsewhere the 0600 config), derives a signing key, an X25519 key and a NATS nkey from it and registers the public keys with the server. From then on NATS logs in with the nkey on `/natsws/<agent id>` instead of the token; a server without the endpoint keeps the token login
- The install token is exchanged for a token pair: a short-lived access token for REST and a single-use refresh token, both bound to the identity by signatures. The agent refreshes after 70 % of the access lifetime and on an expired-token answer; after a long offline time (expired certificate or tokens) it recovers with the identity signature, at most every 30 minutes
- Commands come signed with a command key from the server's pin document and encrypted in a session the server opens with a signed X25519 handshake; answers and stream and terminal output go back encrypted, answers also signed. Each command is checked for signature, clock (30 s), session, sequence window and nonce before anything runs; once the pin document turns signed commands on, plaintext commands are refused and reported
- Package job plans, the self-heal download and certificate answers come sealed to the agent's key and are opened only with a valid command key signature
- The agent follows the dashboard's rotate requests (certificate, token, identity) and an identity reset by an admin
- Patch management on Windows Home editions: the AU policy is ignored there, so the agent also sets the 35-day update pause of the Settings app and renews it once a day while patch management is on; turning it off removes the pause

## 2.25.10.2026 (2026-10-25)

- Connections to the RMM (REST, NATS, downloads from the RMM host) need TLS 1.3 and check the server certificate against the pins of the enrollment token and of the server's signed pin document (`/api/v3/pins/`), which the agent stores and refreshes at start; a self-signed server is accepted when its certificate is pinned. When the pins no longer match, the agent fetches a newer signed pin document at most every 5 minutes. Other hosts keep the system roots and TLS 1.2
- `-insecure` was removed: the flag ends the agent with a pointer to `-cert`, a stored insecure setting is dropped at service start. RMM and update URLs over plain http are refused. An agent that used the insecure mode against an IP address or a name its certificate does not cover cannot connect after this update and has to be reinstalled with the certificate's host name
- Agent updates need the server's signature over URL, version and sha256 for this agent, a valid sha256 and a version newer than the running one; the same version does nothing. Windows updates stop when the work directory cannot be locked down
- Refused certificates, pin rescues, refused updates and a dropped insecure setting are reported to the server as security events
- Check-ins go to `<agent id>.checkin`
- `-auth-file <file>` reads the installer token from a root-only file (0600, no link) and deletes it
- Script environment variables the server refuses (interpreter hooks such as `LD_PRELOAD`, `PERL5OPT`, `JAVA_TOOL_OPTIONS`, `GCONV_PATH`) are dropped by the agent too

## 1.25.10.2026 (2026-10-25)

- `-m install -enroll <file>` enrolls with a signed deployment token, read from the block at the end of a deployment setup exe or from a token file; the token is checked against the Ed25519 key built into the agent, and the server certificate against the token's SPKI pins. The Windows setup runs it by itself when it carries a token
- Client certificates: the agent creates a P-256 key, gets its certificate at enrollment (or on its first run after the update) and renews it after two thirds of its lifetime; every connection to the RMM presents it. A certificate the server or nginx refuses is dropped and replaced
- Package jobs: large and archive packages are downloaded by the agent with resume and sha256 check, unpacked (.zip, .7z, .tar.gz, nothing outside the work folder) and installed as SYSTEM or root, with progress to the server

## 2.21.10.2026 (2026-10-21)

- FreeBSD builds (amd64, arm64): rc.d service run through daemon(8), cron self-healing, mesh install and uninstall, services and service checks through rc.d, processes, boot time, disks, sysctl sensors, ZFS/gmirror/graid state, pf/ipfw state, idle time, suspend with Wake-on-LAN, `/bin/sh` as default shell; keep awake answers "keep awake is not available on FreeBSD"
- TrueNAS SCALE: files under `/root/ulrmm-agent` and `/root/ulrmm-mesh`, scripts in `/var/tmp/ulrmm-agent`, OS reported as TrueNAS with its version; the agent keeps a POSTINIT init script registered and `-m selfheal` restores the units after a TrueNAS update
- Self-healing right after a restore no longer takes the restarted agent for hung
- Terminals fall back to `/bin/sh` when `/bin/bash` is missing; an update refuses a binary built for another OS

## 1.21.10.2026 (2026-10-21)

- Windows: command output that is not UTF-8 is decoded line by line with the OEM or the ANSI code page, whichever reads as text (pnputil output showed "÷" for "ö" in cmd)

## 7.20.10.2026 (2026-10-20)

- Windows: SDIO driver jobs report download progress to the server (bytes so far and pack size), at most every 5 seconds; a slow server does not slow the download

## 5.20.10.2026 (2026-10-20)

- Windows: installs driver updates approved on the server from SDIO driver packs. The agent downloads the pack from the SDIO mirror over https into a folder in its work directory, checks its pieces against the torrent's SHA1 hashes (the first or last piece only when the mirror also has the neighboring file; a broken download resumes at the last good piece), unpacks only the approved driver folders, installs them with the server's install script as SYSTEM and deletes the files. One job at a time; Linux and macOS answer "not supported on this OS"

## 4.20.10.2026 (2026-10-20)

- Windows: winget runs as SYSTEM without a signed-in user; its VC++ runtime package is put on PATH, which Windows does not resolve for SYSTEM (exit 0xC0000135 before). Installs and app updates both benefit

## 3.20.10.2026 (2026-10-20)

- Windows: installs packages from winget on request (exact id, machine scope, silent), as SYSTEM first and with the signed-in user's token where Windows needs it; shares the lock with app updates
- App update ids with characters such as & ! @ + are accepted

## 2.20.10.2026 (2026-10-20)

- Windows: command, script and package output in the system's OEM code page keeps umlauts and other non-ASCII letters instead of dropping them
- Windows: a driver package deleted with pnputil no longer shows in the driver list until the next reboot

## 1.20.10.2026 (2026-10-20)

- Windows: reports installed drivers and devices with problems once a day and on request from the dashboard
- Windows: driver updates from Windows Update are found and installed when the server asks for them; older servers keep the software-only search
- Windows: installing an approved update tries the driver search before reporting it as superseded

## 1.19.10.2026 (2026-10-19)

- Reports system state every five minutes: failed or starting systemd units, mounts with read-only and stale flags and inode usage, time sync source and offset, RAID state (md, ZFS, vendor controllers via their CLI), temperature, fan and voltage sensors (hwmon, IPMI)
- Reports network interfaces with link state, speed and duplex, addresses, bond and bridge membership, and per-second rates for bytes, packets, errors and drops
- Reports containers and virtual machines: Docker and Podman with CPU, memory and network per container, LXD and Incus, plain LXC, Proxmox guests and cluster quorum, Hyper-V on Windows
- Reports CPU, memory, swap and load with the same push, so the server keeps a metric history without polling
- New checks: systemd unit (with optional restart) and container state; metric threshold checks are judged by the server from the pushed values
- Windows reports performance, mounts, interfaces and Hyper-V; macOS reports performance, mounts and interfaces

## 1.14.10.2026 (2026-10-14)

- Process list on macOS shows names and memory again; one ps call replaces the per-process lookups that need cgo
- Process CPU is the current share of the whole machine since the last refresh (all systems), so the total no longer goes past 100 %
- Refreshes closer than half a second reuse the last answer instead of queueing on the agent
- Ending a process on macOS no longer starts lsof and ps for every process to find its children

## 3.11.10.2026 (2026-10-11)

- Updated github.com/klauspost/compress; no known vulnerabilities reachable from the agent

## 2.11.10.2026 (2026-10-11)

- Updated golang.org/x/net and golang.org/x/text and built with Go 1.27.2; clears the known net/http, HTTP/2, TLS and text vulnerabilities (govulncheck: none reachable)

## 1.11.10.2026 (2026-10-11)

- Agent re-implemented from its behaviour specification; wire protocol, install paths, service names and config keys are unchanged, installed agents update in place
- Downloads of agent updates, nushell, deno and the chocolatey install script are checked against the sha256 the server sends; agent updates are fetched over https only, except on agents installed with -insecure
- Registry editor: the default value of a key can be read, created, changed and deleted; SAM, SECURITY and the agent's own configuration and service keys are refused; bad page values, oversized values and symlink keys give an error instead of a crash
- Streamed commands and terminals send one done event with the real exit code; a terminal kill ends the whole process tree; UTF-8 output is split on character boundaries; script output is capped at 4 MiB per stream with a marker
- Unknown shells, malformed scheduled-task payloads and malformed requests get an error reply instead of a crash; PowerShell scripts run with -File so their exit codes reach the dashboard; event log parameter references no longer fall back to the system message table
- Linux and macOS: run as user runs as the console user, agent updates check the new binary and keep a rollback copy, uninstall no longer executes server-supplied script text
- Check-in intervals are clamped to at least 5 seconds; WinTmpDir and natsproxy config keys are honoured; a command timeout of 0 means 60 seconds

## 2.09.10.2026 (2026-10-09)

- Run winget as the signed-in user when the service cannot

## 1.09.10.2026 (2026-10-09)

- App updates over winget, brew and mas, uninstall code and service protection

## 1.08.10.2026 (2026-10-08)

- Verify updates, lock down the Windows work dir and logs

## 2.07.10.2026 (2026-10-07)

- Hold the lid open for keepawake and survive restarts

## 1.07.10.2026 (2026-10-07)

- List, control and read logs of POSIX services

## 1.06.10.2026 (2026-10-06)

- Take the Deno permission list after the first equals sign

## 2.25.09.2026 (2026-09-25)

- Ask SATA disks as sat, count SSH without a pty as active

## 1.25.09.2026 (2026-09-25)

- Report endpoint health and wake support, add keepawake and idle

## 1.24.09.2026 (2026-09-24)

- First release under the UniversalLocal RMM name

