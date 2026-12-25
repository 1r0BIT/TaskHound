# Configuration

Typing the same 15 flags every time gets old fast. TaskHound supports TOML config files so you can set defaults once and forget about them (until they break something).

## Config File Locations

TaskHound looks for a config file in this order and loads the first one that exists:

1. `./taskhound.toml` in the current working directory
2. `./config/taskhound.toml`
3. `~/.config/taskhound/taskhound.toml`

Only one file is loaded; files are not merged. Config values supply defaults for
flags you don't pass on the command line:

**CLI args > Config file > Built-in defaults**

There is no generic environment-variable layer and no `${VAR}` interpolation in config
values. Only a few dedicated environment variables are read by the tool itself, such as
`KRB5CCNAME` (Kerberos) and `DEBUG` / `TASKHOUND_DEBUG` (debug logging).

## Example Config

```toml
[authentication]
username = "cloud.strife"
domain = "SHINRA.LOCAL"
# password = "Buster$word97!"  # Stored in plaintext; keep this file private

[target]
dc_ip = "10.0.0.1"
threads = 10
timeout = 30  # example override; connection timeout in seconds (default: 5)

[bloodhound]
live = true
connector = "http://127.0.0.1:8080"
api_key = "YOUR_API_KEY"           # Secret key value
api_key_id = "YOUR_KEY_ID"         # Key ID
# timeout = 120                    # Optional HTTP timeout override in seconds

[bloodhound.opengraph]
mode = "upload"   # off | generate | upload

[laps]
enabled = true

[cache]
ttl = 86400  # 24 hours
```

See `config/taskhound.toml.example` in the repo for every available option with comments. There are more knobs than you'll probably ever need.

## Secrets in Config Files

Config values are taken literally: `${VAR}` or `$VAR` syntax is **not** expanded, `~` is
not expanded in path values, and there is no environment-variable override layer. A
password or API key placed in `taskhound.toml` is stored in plaintext, so restrict the
file's permissions (for example `chmod 600`) and keep it out of version control. To avoid
writing secrets to disk at all, pass them on the command line (for example `-p`,
`--bh-api-key`, `--bh-api-key-id`) instead.

## Sections Reference

| Section | What it covers |
|---------|---------------|
| `[authentication]` | Username, domain, password, hashes, kerberos, AES key |
| `[target]` | DC IP, nameserver, threads, timeout, rate limiting, jitter |
| `[scanning]` | Offline mode, include/exclude filters, credential guard detection |
| `[opsec]` | Subsystem disable/enable lists, full OPSEC toggle |
| `[cache]` | SQLite cache settings, TTL |
| `[laps]` | LAPS toggle, custom admin username, force flag |
| `[bloodhound]` | Connection details and OpenGraph settings |
| `[ldap]` | Separate LDAP creds, tier-0 detection, Global Catalog server |
| `[dpapi]` | DPAPI loot toggle, DPAPI_SYSTEM key |
| `[output]` | Formats, directory, backup toggle, verbosity |
