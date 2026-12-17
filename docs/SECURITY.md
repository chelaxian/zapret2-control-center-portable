# Security and privacy

## Never commit runtime state

The `data/` directory is intentionally ignored. It can contain:

- your selected domains and measurement history;
- private DNS service URLs or profile identifiers;
- generated LAN gateway credentials;
- generated engine profiles and local IP addresses.

Do not copy real `hosts.json`, `dns.json`, `smartdns.conf`, `linux-access.json`, logs, backups, or exported JSON into this repository.

## Credentials

The Linux LAN gateway creates a random administrator password on first start and stores it with mode `0600` in:

```text
/opt/zapret2/panel-linux/data/linux-access.json
```

Rotate it by stopping the gateway, deleting only that file, and starting the service again. The application then generates a new random password.

## Network exposure

- Windows backend listens only on `127.0.0.1:8788`.
- Linux privileged backend remains in the `zapretns` namespace and is not exposed directly.
- The authenticated Linux gateway is the only supported LAN entry point.
- The internal SOCKS port is not published to the LAN by the clean Linux installer. Do not enable that exposure unless you understand the consequences and protect the port.

## Updates and rollback

Engine updates are downloaded only from official GitHub releases. The updater validates GitHub SHA-256 digests and release checksums, stages files, validates a profile when possible, creates a backup, and rolls back on failure. Nevertheless, take your own backup before major host or engine changes.

## Reporting sensitive data

If secret material accidentally reaches a commit, rotate the secret and rewrite/remake the private repository. Treat the old repository copy as compromised.
