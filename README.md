# RustShare

Share a Windows Command Prompt with one guest. The guest can watch the shell. The host can grant and revoke keyboard control.

Build the Windows executable with `cargo build --release --locked`. If you have the release ZIP, extract it, open PowerShell in that folder, and use `.\rustshare.exe` in place of `cargo run --` in the commands below.

## Try it on one Windows computer

1. In the host terminal, run `cargo run -- host`.
2. In the guest terminal, run `cargo run -- join JOIN_CODE --request-control` with the join code printed by the host.
3. In the host terminal, answer `y` and press Enter to grant control. Press Enter by itself to keep the guest read-only.
4. At a fresh host shell prompt, type `~r` without pressing Enter to revoke keyboard control. Run `exit` in the host shell to end the session.

## Connect over the internet

Run the relay on a Windows machine with a TCP port reachable by both participants. Run the host and guest on Windows. The relay terminates TLS and can read the session traffic, so use a relay you trust.

On the relay machine, start a relay with a certificate generated for this run.

```powershell
cargo run -- relay 0.0.0.0:4433 --self-signed
```

Allow inbound TCP port 4433 on the relay's network for your participants. Copy the certificate SHA-256 fingerprint directly from the relay console or obtain it through an authenticated channel. The relay generates a new fingerprint each time it starts with `--self-signed`.

On the host machine, replace `RELAY_ADDRESS` with the relay's reachable DNS name or IPv4 address and `FINGERPRINT` with that verified fingerprint.

```powershell
cargo run -- host --relay RELAY_ADDRESS:4433 --pin FINGERPRINT
```

Send the full internet invite to your guest. It expires after two minutes and accepts one connection.

```powershell
cargo run -- join "INVITE_CODE" --request-control
```

The host grants control with `y` and Enter, and revokes it with `~r` at a fresh shell prompt. A guest who only wants to watch can omit `--request-control`.

For a local TLS test, bind the relay to `127.0.0.1:4433` and use `127.0.0.1:4433` as the relay address. For a relay with a CA-issued PFX, use `cargo run -- relay 0.0.0.0:4433 relay.pfx` and provide its password in `RUSTSHARE_PFX_PASSWORD`. Hosts can then use the relay's certificate hostname and omit `--pin`.

RustShare is MIT-licensed and builds without third-party Cargo crates.
