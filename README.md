# exchange

Fast LAN file transfer over TCP with SHA-256 integrity checking.

## Build

```sh
gcc -O2 exchange.c -o exchange -lssl -lcrypto
```

Requires OpenSSL development headers (`libssl-dev` / `openssl-devel`).

## Usage

On the **receiving** machine:

```sh
./exchange serve [port]          # default port 7878
```

It prints your LAN addresses and waits for incoming transfers.

On the **sending** machine:

```sh
./exchange send <host>[:<port>] <file|dir> [...]
```

Examples:

```sh
./exchange send 192.168.1.42 report.pdf
./exchange send 192.168.1.42:9000 ./photos ./notes.txt
```

Received files land in `./received/` on the server (created automatically),
preserving the directory structure of what was sent.

## Integrity

Every file is hashed with SHA-256 on both ends and the digests are compared.
The sender pipelines transfers (it doesn't stall for an acknowledgement after
each file), so directories of many small files transfer without a per-file
round-trip. A checksum mismatch is reported per file and doesn't abort the
rest of the batch.

## Ignored directories

When sending a directory tree, these are skipped (large and regenerable):

- hidden names — `.git`, `.venv`, etc. (anything starting with `.`)
- `node_modules`, `ve`, `venv`, `__pycache__`

To change the list, edit `IGNORE_DIRS` in `exchange.c` and rebuild.
