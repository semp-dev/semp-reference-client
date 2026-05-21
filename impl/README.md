# impl/

Language implementations of the reference client. Each impl reads the
same config schema (`shared/config/`), the same SQLite schema
(`shared/schema/`), and produces byte-identical wire output.

## Parity matrix

| Feature | `impl/go` | `impl/ts` |
|---|---|---|
| CLI subcommands | yes, 13 (register, send, fetch, inbox, sent, read, keys, export, import, block, unblock, blocklist, status) | yes, 13 |
| Transport: WebSocket (ws/wss) | yes | yes |
| Transport: HTTP/2 (http/https) | yes | yes |
| Crypto suite: x25519-chacha20-poly1305 | yes | yes |
| Crypto suite: pq-kyber768-x25519 | yes | yes |
| SQLite store | yes (modernc.org/sqlite) | yes (better-sqlite3) |
| `.semp` export/import | yes | yes |
| Background session rekey | yes | yes |

Both impls are CLI-only. There is no GUI in either implementation;
the reference impls are here to demonstrate protocol behavior.
