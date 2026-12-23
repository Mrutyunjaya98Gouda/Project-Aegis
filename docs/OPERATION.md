# Operation

## Settings
`/etc/aegis/aegis.toml`. After a change, `sudo /usr/lib/aegis/aegis-daemon --check` tests it, and
`sudo systemctl restart aegis` uses it. A mistake stops the daemon, and new devices then stay off.

| Setting | Default | Meaning |
|---|---|---|
| `scan.limit_mib` | 4096 | How much of each disk is read. 0 reads all of it |
| `scan.timeout_secs` | 900 | How long one scan may take, a week at most. What was read until then counts as a part |
| `scan.rules` | `/usr/share/aegis/rules`, `/etc/aegis/rules.d` | Directories with `*.yar` files |
| `policy.allow_hubs` | true | Hubs work without approval. Devices behind them do not |
| `policy.boot_settle_secs` | 5 | During the boot, wait until no USB device has appeared for this long, and trust those that did |
| `audit.max_size_mib` | 64 | Start a new log at this size. The old one is kept |

## Own rules
Put YARA files in `/etc/aegis/rules.d`. They run on pieces of the raw disk, not on files:
`filesize`, `at 0` and the YARA modules do not work. To try them on a file:
`cargo run --release -p aegis-analysis --example scan -- RULE_DIRECTORY FILE`

## Is it working?
`aegisctl status` ends with exit status 0 if new devices are refused and nothing needs attention.
Use it as the health check. The service also has a systemd watchdog. Messages are JSON in the
journal: `journalctl -u aegis -o cat`

## Files

| Path | Content |
|---|---|
| `/var/log/aegis/` | The audit log. Root only |
| `/var/lib/aegis/` | Keys of the log, and remembered devices |
| `/run/aegis/` | Socket, and the state that udev uses |

**Backup:** copy both directories in `/var`. Without the keys, the log can only be checked with
`aegisctl verify-log --public-key`. **Restore:** stop the service, copy them back with their owners,
start it.

## Troubleshooting

**No USB device works any more, not even a keyboard.** In order of convenience:
1. `sudo aegisctl approve ID`, or over SSH.
2. `sudo systemctl stop aegis; sudo aegisctl recover --connected`
3. Restart with the devices plugged in. Those are trusted.
4. At the boot menu, add `aegis.disable` to the line of the kernel. Aegis then does not start.

**"you are not in the group aegis".** `sudo usermod -aG aegis NAME`, then log in again.

**A disk is in quarantine because it "could not be scanned".** It may have been unplugged, or the
card was changed at that moment. `aegisctl rescan ID`.

**The service does not start.** `journalctl -u aegis -n 20` names the line of the settings or the
rule. Another cause: a changed audit log. Aegis keeps it under another name, reports it in
`aegisctl status`, and starts a new one.

**"The audit log is missing".** Somebody deleted it. Aegis started a new one, and the warning goes away
with the next start.

**A phone or a firmware updater does not work.** Such devices disconnect and return as another
device. Approve each one.
