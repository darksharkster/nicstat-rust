# nicstat-rust

A Linux port of `nicstat` (v1.95) written in Rust, reporting network interface traffic, link utilization, and TCP/UDP statistics.

## Features

- **Per-interface traffic metrics:** Read/write throughput (`rKB/s`, `wKB/s` or `rMbps`, `wMbps`), packet rates (`rPk/s`, `wPk/s`), average packet sizes (`rAvs`, `wAvs`), and link utilization (`%Util`, or split `%rUtil` and `%wUtil`).
- **Multiple output views:** Default full table, split read/write utilization (`-U`), summary totals (`-s`), extended error/collision/saturation stats (`-x`), and colon-delimited parseable output (`-p`).
- **Protocol counters:** Optional TCP (`-t`) and UDP (`-u`) statistics sourced from `/proc/net/snmp` and `/proc/net/netstat`.
- **Link speed & duplex detection:** Queries interface state and `ethtool` settings via `ioctl`, with manual overrides via `-S` for interfaces that do not report speed or duplex automatically.
- **Compact release binary:** Uses `std::env::args()` instead of heavy CLI frameworks and supports size-optimized release builds.

## Project Layout

```text
nicstat-rust/
├── .gitignore
├── Cargo.toml
└── src/
    └── nicstat.rs
```

## Building

Build an optimized release binary from the repository root:

```bash
cargo build --release
```

The compiled binary will be at `target/release/nicstat`.

## Usage

```text
USAGE: nicstat [-hvnsxpztualMU] [-i int[,int...]] [-S int:mbps[,int:mbps...]] [interval [count]]

        -h                 # help
        -v                 # show version (1.95)
        -i interface       # track interface only (comma-separated)
        -n                 # show non-local interfaces only (exclude loopback)
        -s                 # summary output
        -x                 # extended output
        -p                 # parseable output
        -z                 # skip zero value lines
        -t                 # show TCP statistics
        -u                 # show UDP statistics
        -a                 # equivalent to "-x -u -t"
        -l                 # list interface(s)
        -M                 # output in Mbits/sec
        -U                 # separate %rUtil and %wUtil
        -S int:mbps[fd|hd] # specify interface speed (Mbits/sec) and duplex
```

### Examples

```bash
# Summary since boot
./target/release/nicstat

# Sample every 1 second, excluding loopback interfaces
./target/release/nicstat -n 1

# Sample every 2 seconds for 5 iterations in Mbps with split read/write utilization
./target/release/nicstat -M -U 2 5

# Extended NIC stats plus TCP and UDP stats every 1 second
./target/release/nicstat -a 1

# Track specific interfaces and set manual speed/duplex (1000 Mbps full duplex)
./target/release/nicstat -i eth0,eth1 -S eth0:1000fd 1

# List detected interfaces, state, and speed
./target/release/nicstat -l
```

## Notes & Platform Support

- **Operating system:** Targets Linux (`/proc/net/dev`, `/proc/net/snmp`, `/proc/net/netstat`, `/proc/uptime`, and Linux `ioctl` calls).
- **Speed & utilization accuracy:** Virtual or container network interfaces often do not expose `ethtool` speed/duplex values (`%Util` may show `0.00` unless overridden with `-S`).

## License

Based on `nicstat` (v1.95), originally created by Brendan Gregg and Tim Cook under the Artistic License 2.0.
