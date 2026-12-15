# Review of the Rust `nicstat` port

I read this for correctness first, with the most attention on how stats are read from `/proc` and aggregated. I haven't compiled or run it, so some points are from reading the code against Linux's file formats.

## Real bugs in stats gathering

**1. TCP byte counters are always zero.** `read_tcp_stats` looks up `("TcpExt", "InOctets")` and `("TcpExt", "OutOctets")`. Those keys don't exist in `TcpExt`. `InOctets`/`OutOctets` live under `IpExt` in `/proc/net/netstat`, and they count all IP traffic, not just TCP. So `InKB/s` and `OutKB/s` will print `0.00` forever. Linux has no per-protocol TCP byte counter in these files, so the options are to drop those columns or relabel them as IP-level and read `IpExt`.

**2. UDP errors are double counted.** You compute `in_errors = InErrors + NoPorts + RcvbufErrors`. In the kernel, `Udp: InErrors` already includes `RcvbufErrors` (and `InCsumErrors`). `NoPorts` is the only one that's separate. Use `InErrors + NoPorts`.

**3. `Sat` is a muddled sum.** `sat = ierr + idrop + ififo + oerr + odrop + coll + carrier`:
- It already includes `ierr`, `oerr` and `coll`, which have their own columns, so they're counted twice in the display.
- It includes `odrop` (col 11) but not `ofifo` (col 12), which is inconsistent.
- It includes `carrier`, which isn't really saturation.

Pick a definition, such as rx drop + rx fifo + tx drop + tx fifo, and apply it symmetrically. The `nocp` and `defer` fields are dead weight and can go.

**4. TCP fields are mislabelled.** Several fields are named after Solaris concepts but filled with different Linux counters:
- `in_data_inorder_segs` is filled from `InSegs`, which counts all segments including pure ACKs.
- `retrans_bytes` is filled from `RetransSegs`, which is segments, not bytes.
- `OutSegs` includes retransmits.

These are fine as numbers, but the names mislead. Rename them or fix the source.

**5. Wall clock is used for `dt`.** `now_secs()` uses `SystemTime`. An NTP step or manual clock change gives a negative or huge `dt`. Your `.max(0.001)` hides the negative case and produces absurd rates. Use `Instant` (monotonic) for all interval math. `boot_time` is also computed as wall-now minus `/proc/uptime`, so any later clock step corrupts the "since boot" first sample.

**6. NICs that appear mid-run get a bogus first sample.** A NIC with `old.timestamp == 0.0` gets `old.timestamp = boot_time` and `old` counters of zero. On the first iteration that gives since-boot averages, which is intended. For an interface that shows up later (a veth, docker bridge, or a NIC that came back after being down), you print its lifetime total divided by uptime as if it were an interval rate. Seed `old = new` instead and skip that line. The same applies to a NIC that was skipped for a few iterations: `existing.old = existing.new` is stale, so `dt` spans the whole gap.

**7. `saturating_sub` hides counter resets and wraps.** It's fine for 64-bit counters and sensible for resets (a module reload gives 0 rather than a huge number). Just be aware that it silently drops the interval on a 32-bit wrap or reset. That's a deliberate tradeoff, so it's worth a comment.

## Output and behaviour issues

- **`time_label()` is UTC, not local time.** It's seconds-of-day from the epoch. That matches Dublin only in winter, and original `nicstat` prints local time. Use `libc::localtime_r` or the `time`/`chrono` crates.
- **TCP and UDP lines break `-p` output.** They're printed unconditionally, before the header, and in parseable mode they corrupt the colon-separated stream. Print them after the per-NIC block and skip or reformat them in parseable mode.
- **Interval `0` causes a busy loop.** Reject `interval == 0`.
- **The `max_loops` match has a redundant check.** `args.interval == 1 && !args.has_positional_args` can be just `!args.has_positional_args`, since the interval is only 1 by default when there are no positionals.
- **A nonexistent `-i eth9` silently prints nothing.** Warn when a tracked name never matched.

## What looks correct

- The `/proc/net/dev` column indices match the kernel format (rx 0–7, tx 8–15).
- The `EthtoolCmd` layout matches `struct ethtool_cmd` (44 bytes).
- `speed_hi << 16 | speed` and the `0xFFFFFFFF` check for unknown speed are right.
- The `parse_proc_kv_tables` header/value pairing is right, and skipping `MaxConn: -1` via `parse::<u64>()` failing is a nice incidental fix.
- `calc_util` handles half duplex (sum) and full duplex (max of rx and tx) properly.

## Simplification

**Drop the ioctls and `unsafe` for link info.** Read sysfs instead:

```rust
fn read_link(name: &str) -> (bool, u64, u8) {
    let base = format!("/sys/class/net/{name}");
    let up = fs::read_to_string(format!("{base}/operstate"))
        .map(|s| s.trim() == "up").unwrap_or(false);
    let mbps: i64 = fs::read_to_string(format!("{base}/speed"))
        .ok().and_then(|s| s.trim().parse().ok()).unwrap_or(-1);
    let duplex = match fs::read_to_string(format!("{base}/duplex")).ok().as_deref().map(str::trim) {
        Some("full") => DUPLEX_FULL,
        Some("half") => DUPLEX_HALF,
        _ => DUPLEX_UNKNOWN,
    };
    (up, if mbps > 0 { mbps as u64 * 1_000_000 } else { 0 }, duplex)
}
```

Loopback is `name == "lo"` or the `flags` file's `0x8` bit. This also avoids `ETHTOOL_GSET`, which is deprecated in favour of `ETHTOOL_GLINKSETTINGS`. It removes the socket, the `ifreq` handling, and most of `libc`, leaving only the SIGCONT handler.

**Other cleanups:**
- Parse `/proc/net/snmp` and `/proc/net/netstat` once per iteration into one map, instead of re-parsing `snmp` separately for TCP and UDP. Keep the files open or just re-read them; `fs::read_to_string` is simpler than seeking a `BufReader`.
- Replace the hand-rolled option parsing with `lexopt` or `clap`. The `chars = "".chars(); break;` dance in the `-i`/`-S` arms is redundant, since `break` already exits the loop.
- Collapse the seven `OutputStyle` variants into formatting flags (`extended`, `util_split`, `parseable`). The seven near-duplicate `println!` arms are where future column mismatches will creep in.
- Compute `NicStats` deltas in one `fn delta(&self) -> Rates` method on `NicData`, so the per-NIC loop only formats.

If you want, I can sketch the `Instant`-based timing plus the "seed `old = new` for new NICs" change, since those two touch the aggregation core the most.
