use libc::{
    c_int, ifreq, ioctl, sighandler_t, signal, socket, AF_INET, IFF_LOOPBACK, IFF_UP, SIGCONT,
    SIOCETHTOOL, SIOCGIFFLAGS, SOCK_DGRAM,
};
use std::env;
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::mem;
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const ETHTOOL_GSET: u32 = 0x00000001;
const DUPLEX_HALF: u8 = 0x00;
const DUPLEX_FULL: u8 = 0x01;
const DUPLEX_UNKNOWN: u8 = 0xff;

#[repr(C)]
#[derive(Clone, Copy)]
struct EthtoolCmd {
    cmd: u32,
    supported: u32,
    advertising: u32,
    speed: u16,
    duplex: u8,
    port: u8,
    phy_address: u8,
    transceiver: u8,
    autoneg: u8,
    mdio_support: u8,
    maxtxpkt: u32,
    maxrxpkt: u32,
    speed_hi: u16,
    eth_tp_mdix: u8,
    eth_tp_mdix_ctrl: u8,
    lp_advertising: u32,
    reserved: [u32; 2],
}

const NICSTAT_VERSION: &str = "1.95";
const PAGE_SIZE: usize = 20;

static CAUGHT_CONT: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_sigcont(_: c_int) {
    CAUGHT_CONT.store(true, Ordering::SeqCst);
}

struct Args {
    interfaces: Vec<String>,
    nonlocal: bool,
    summary: bool,
    extended: bool,
    parseable: bool,
    skip_zero: bool,
    tcp: bool,
    udp: bool,
    all: bool,
    list: bool,
    mbps: bool,
    util_split: bool,
    speeds: Vec<String>,
    interval: u64,
    count: Option<u64>,
    has_positional_args: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OutputStyle {
    Full,
    FullUtil,
    Summary,
    Parseable,
    Extended,
    ExtendedUtil,
    ExtendedParseable,
}

#[derive(Clone, Copy, Debug)]
struct SpeedOverride {
    speed_bps: u64,
    duplex: u8,
}

#[derive(Clone, Copy, Default)]
struct NicStats {
    timestamp: f64,
    rbytes: u64,
    wbytes: u64,
    rpackets: u64,
    wpackets: u64,
    ierr: u64,
    oerr: u64,
    coll: u64,
    #[allow(dead_code)]
    nocp: u64,
    #[allow(dead_code)]
    defer: u64,
    sat: u64,
}

struct NicData {
    name: String,
    is_up: bool,
    is_loopback: bool,
    speed_bps: u64,
    duplex: u8,
    report: bool,
    old: NicStats,
    new: NicStats,
}

#[derive(Clone, Copy, Default)]
struct IpStats {
    timestamp: f64,
    in_octets: u64,
    out_octets: u64,
}

#[derive(Clone, Copy, Default)]
struct TcpStats {
    timestamp: f64,
    in_data_inorder_segs: u64,
    out_data_segs: u64,
    #[allow(dead_code)]
    in_data_unorder_segs: u64,
    #[allow(dead_code)]
    in_data_unorder_bytes: u64,
    #[allow(dead_code)]
    estab_resets: u64,
    #[allow(dead_code)]
    out_rsts: u64,
    #[allow(dead_code)]
    attempt_fails: u64,
    #[allow(dead_code)]
    retrans_bytes: u64,
    passive_opens: u64,
    active_opens: u64,
    #[allow(dead_code)]
    half_open_drop: u64,
    #[allow(dead_code)]
    listen_drop: u64,
    #[allow(dead_code)]
    listen_drop_q0: u64,
}

#[derive(Clone, Copy, Default)]
struct UdpStats {
    timestamp: f64,
    in_datagrams: u64,
    out_datagrams: u64,
    in_errors: u64,
    out_errors: u64,
}

fn print_usage(exit_code: i32) -> ! {
    eprintln!(
        "USAGE: nicstat [-hvnsxpztualMU] [-i int[,int...]] [-S int:mbps[,int:mbps...]] [interval [count]]\n\
         \n\
         \t-h\t\t# help\n\
         \t-v\t\t# show version ({NICSTAT_VERSION})\n\
         \t-i interface\t# track interface only\n\
         \t-n\t\t# show non-local interfaces only (exclude lo0)\n\
         \t-s\t\t# summary output\n\
         \t-x\t\t# extended output\n\
         \t-p\t\t# parseable output\n\
         \t-z\t\t# skip zero value lines\n\
         \t-t\t\t# show TCP statistics\n\
         \t-u\t\t# show UDP statistics\n\
         \t-a\t\t# equivalent to \"-x -u -t\"\n\
         \t-l\t\t# list interface(s)\n\
         \t-M\t\t# output in Mbits/sec\n\
         \t-U\t\t# separate %rUtil and %wUtil\n\
         \t-S int:mbps[fd|hd] # specify interface speed (Mbits/sec) and duplex"
    );
    process::exit(exit_code);
}

fn next_opt_val(args: &mut impl Iterator<Item = String>, flag: char) -> String {
    args.next().unwrap_or_else(|| {
        eprintln!("nicstat: option requires an argument -- '{flag}'");
        process::exit(1);
    })
}

fn parse_args() -> Args {
    let mut raw = env::args();
    let _prog = raw.next();

    let mut opts = Args {
        interfaces: Vec::new(),
        nonlocal: false,
        summary: false,
        extended: false,
        parseable: false,
        skip_zero: false,
        tcp: false,
        udp: false,
        all: false,
        list: false,
        mbps: false,
        util_split: false,
        speeds: Vec::new(),
        interval: 1,
        count: None,
        has_positional_args: false,
    };

    let mut positionals: Vec<String> = Vec::new();
    let mut end_of_opts = false;

    while let Some(arg) = raw.next() {
        if end_of_opts || !arg.starts_with('-') || arg == "-" {
            positionals.push(arg);
            continue;
        }
        if arg == "--" {
            end_of_opts = true;
            continue;
        }
        if arg == "--help" {
            print_usage(0);
        }
        if arg == "--version" {
            println!("nicstat {NICSTAT_VERSION}");
            process::exit(0);
        }

        let mut chars = arg[1..].chars();
        while let Some(ch) = chars.next() {
            match ch {
                'h' => print_usage(0),
                'v' => {
                    println!("nicstat {NICSTAT_VERSION}");
                    process::exit(0);
                }
                'n' => opts.nonlocal = true,
                's' => opts.summary = true,
                'x' => opts.extended = true,
                'p' => opts.parseable = true,
                'z' => opts.skip_zero = true,
                't' => opts.tcp = true,
                'u' => opts.udp = true,
                'a' => opts.all = true,
                'l' => opts.list = true,
                'M' => opts.mbps = true,
                'U' => opts.util_split = true,
                'i' => {
                    let val: String = if chars.as_str().is_empty() {
                        next_opt_val(&mut raw, 'i')
                    } else {
                        let rest = chars.as_str().to_string();
                        chars = "".chars();
                        rest
                    };
                    opts.interfaces
                        .extend(val.split(',').filter(|s| !s.is_empty()).map(String::from));
                    break;
                }
                'S' => {
                    let val: String = if chars.as_str().is_empty() {
                        next_opt_val(&mut raw, 'S')
                    } else {
                        let rest = chars.as_str().to_string();
                        chars = "".chars();
                        rest
                    };
                    opts.speeds
                        .extend(val.split(',').filter(|s| !s.is_empty()).map(String::from));
                    break;
                }
                _ => {
                    eprintln!("nicstat: invalid option -- '{ch}'");
                    print_usage(1);
                }
            }
        }
    }

    if let Some(iv_str) = positionals.first() {
        opts.has_positional_args = true;
        opts.interval = iv_str.parse::<u64>().unwrap_or_else(|_| {
            eprintln!("nicstat: invalid interval: {iv_str}");
            process::exit(1);
        });
    }
    if let Some(cnt_str) = positionals.get(1) {
        opts.has_positional_args = true;
        opts.count = Some(cnt_str.parse::<u64>().unwrap_or_else(|_| {
            eprintln!("nicstat: invalid count: {cnt_str}");
            process::exit(1);
        }));
    }
    if positionals.len() > 2 {
        eprintln!("nicstat: too many positional arguments");
        print_usage(1);
    }

    opts
}

fn now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

fn fetch_boot_time() -> f64 {
    let uptime_str = fs::read_to_string("/proc/uptime").unwrap_or_else(|e| {
        eprintln!("nicstat: error reading /proc/uptime: {e}");
        process::exit(2);
    });
    let uptime: f64 = uptime_str
        .split_whitespace()
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| {
            eprintln!("nicstat: cannot parse uptime from /proc/uptime");
            process::exit(2);
        });
    now_secs() - uptime
}

fn parse_speed_overrides(specs: &[String]) -> HashMap<String, SpeedOverride> {
    let mut map = HashMap::new();
    for spec in specs {
        let Some((iface, rest)) = spec.split_once(':') else {
            eprintln!("nicstat: invalid -S argument: {spec}");
            process::exit(1);
        };
        let (num_str, duplex) = if let Some(s) = rest.strip_suffix("fd") {
            (s, DUPLEX_FULL)
        } else if let Some(s) = rest.strip_suffix("hd") {
            (s, DUPLEX_HALF)
        } else {
            (rest, DUPLEX_FULL)
        };
        let mbps: u64 = num_str
            .parse::<u64>()
            .unwrap_or_else(|_: std::num::ParseIntError| {
                eprintln!("nicstat: invalid speed in -S argument: {spec}");
                process::exit(1);
            });
        map.insert(
            iface.to_string(),
            SpeedOverride {
                speed_bps: mbps * 1_000_000,
                duplex,
            },
        );
    }
    map
}

fn query_iface_ioctl(sock: c_int, name: &str) -> (bool, bool, u64, u8) {
    let Ok(c_name) = CString::new(name) else {
        return (false, false, 0, DUPLEX_UNKNOWN);
    };
    let mut ifr: ifreq = unsafe { mem::zeroed() };
    let bytes = c_name.as_bytes_with_nul();
    if bytes.len() > ifr.ifr_name.len() {
        return (false, false, 0, DUPLEX_UNKNOWN);
    }
    for (dst, &src) in ifr.ifr_name.iter_mut().zip(bytes.iter()) {
        *dst = src as libc::c_char;
    }

    let (is_up, is_loopback) = unsafe {
        if ioctl(sock, SIOCGIFFLAGS, &mut ifr) < 0 {
            (false, false)
        } else {
            let flags = ifr.ifr_ifru.ifru_flags as c_int;
            ((flags & IFF_UP) != 0, (flags & IFF_LOOPBACK) != 0)
        }
    };


    let mut ecmd: EthtoolCmd = unsafe { mem::zeroed() };
    ecmd.cmd = ETHTOOL_GSET;
    ifr.ifr_ifru.ifru_data = (&mut ecmd as *mut EthtoolCmd).cast::<libc::c_char>();

    let (speed_bps, duplex) = unsafe {
        if ioctl(sock, SIOCETHTOOL, &mut ifr) == 0 {
            let speed_mbps = ((ecmd.speed_hi as u32) << 16) | (ecmd.speed as u32);
            let bps = if speed_mbps == u32::MAX || speed_mbps == 0 {
                0
            } else {
                (speed_mbps as u64) * 1_000_000
            };
            (bps, ecmd.duplex)
        } else {
            (0, DUPLEX_UNKNOWN)
        }
    };

    (is_up, is_loopback, speed_bps, duplex)
}

fn update_nics(
    sock: c_int,
    nics: &mut Vec<NicData>,
    tracked: &HashSet<String>,
    nonlocal: bool,
    list_only: bool,
    overrides: &HashMap<String, SpeedOverride>,
) {
    for nic in nics.iter_mut() {
        nic.report = false;
    }

    let content = fs::read_to_string("/proc/net/dev").unwrap_or_else(|e| {
        eprintln!("nicstat: failed to read /proc/net/dev: {e}");
        process::exit(2);
    });
    let ts = now_secs();

    for line in content.lines().skip(2) {
        let Some((raw_name, rest)) = line.split_once(':') else {
            continue;
        };
        let name = raw_name.trim();
        if !tracked.is_empty() && !tracked.contains(name) {
            continue;
        }

        let cols: Result<Vec<u64>, _> = rest
            .split_whitespace()
            .map(str::parse::<u64>)
            .collect();

        let Ok(cols) = cols else {
            continue;
        };

        if cols.len() < 16 {
            continue;
        }

        // /proc/net/dev columns:
        // 0:rbytes 1:rpackets 2:ierr 3:idrop 4:ififo 5:iframe 6:icompressed 7:imulticast
        // 8:wbytes 9:wpackets 10:oerr 11:odrop 12:ofifo 13:coll 14:carrier 15:wcompressed
        let stats = NicStats {
            timestamp: ts,
            rbytes: cols[0],
            rpackets: cols[1],
            ierr: cols[2],
            nocp: cols[3] + cols[4],
            sat: cols[2] + cols[3] + cols[4] + cols[10] + cols[11] + cols[13] + cols[14],
            wbytes: cols[8],
            wpackets: cols[9],
            oerr: cols[10],
            coll: cols[13],
            defer: cols[14],
        };

        let (is_up, is_loopback, mut speed_bps, mut duplex) = query_iface_ioctl(sock, name);
        if let Some(ov) = overrides.get(name) {
            speed_bps = ov.speed_bps;
            duplex = ov.duplex;
        }

        if nonlocal && is_loopback {
            continue;
        }
        if !is_up && !list_only && speed_bps == 0 {
            continue;
        }

        if let Some(existing) = nics.iter_mut().find(|n| n.name == name) {
            existing.old = existing.new;
            existing.new = stats;
            existing.is_up = is_up;
            existing.is_loopback = is_loopback;
            if speed_bps > 0 {
                existing.speed_bps = speed_bps;
                existing.duplex = duplex;
            }
            existing.report = true;
        } else {
            nics.push(NicData {
                name: name.to_string(),
                is_up,
                is_loopback,
                speed_bps,
                duplex,
                report: true,
                old: NicStats::default(),
                new: stats,
            });
        }
    }
}

fn parse_proc_kv_tables(reader: &mut BufReader<File>) -> HashMap<(String, String), u64> {
    let _ = reader.seek(SeekFrom::Start(0));
    let mut lines = reader.lines().map_while(Result::ok);
    let mut map = HashMap::new();

    while let (Some(header_line), Some(val_line)) = (lines.next(), lines.next()) {
        let Some((prefix_h, keys_str)) = header_line.split_once(':') else {
            continue;
        };
        let Some((prefix_v, vals_str)) = val_line.split_once(':') else {
            continue;
        };
        if prefix_h != prefix_v {
            continue;
        }
        let prefix = prefix_h.trim().to_string();
        for (k, v) in keys_str.split_whitespace().zip(vals_str.split_whitespace()) {
            if let Ok(num) = v.parse::<u64>() {
                map.insert((prefix.clone(), k.to_string()), num);
            }
        }
    }
    map
}

fn read_ip_stats(netstat: &mut BufReader<File>) -> IpStats {
    let kv = parse_proc_kv_tables(netstat);
    let get = |k: &str| *kv.get(&("IpExt".into(), k.into())).unwrap_or(&0);
    IpStats {
        timestamp: now_secs(),
        in_octets: get("InOctets"),
        out_octets: get("OutOctets"),
    }
}

fn read_udp_stats(snmp: &mut BufReader<File>) -> UdpStats {
    let kv = parse_proc_kv_tables(snmp);
    let get = |k: &str| *kv.get(&("Udp".into(), k.into())).unwrap_or(&0);
    UdpStats {
        timestamp: now_secs(),
        in_datagrams: get("InDatagrams"),
        out_datagrams: get("OutDatagrams"),
        in_errors: get("InErrors") + get("NoPorts") + get("RcvbufErrors"),
        out_errors: get("SndbufErrors"),
    }
}

fn read_tcp_stats(snmp: &mut BufReader<File>, netstat: &mut BufReader<File>) -> TcpStats {
    let snmp_kv = parse_proc_kv_tables(snmp);
    let ext_kv = parse_proc_kv_tables(netstat);
    let tcp_get = |k: &str| *snmp_kv.get(&("Tcp".into(), k.into())).unwrap_or(&0);
    let tcpext_get = |k: &str| *ext_kv.get(&("TcpExt".into(), k.into())).unwrap_or(&0);

    TcpStats {
        timestamp: now_secs(),
        in_data_inorder_segs: tcp_get("InSegs"),
        out_data_segs: tcp_get("OutSegs"),
        in_data_unorder_segs: tcpext_get("TCPOFOQueue"),
        in_data_unorder_bytes: 0,
        estab_resets: tcp_get("EstabResets"),
        out_rsts: tcp_get("OutRsts"),
        attempt_fails: tcp_get("AttemptFails"),
        retrans_bytes: tcp_get("RetransSegs"),
        passive_opens: tcp_get("PassiveOpens"),
        active_opens: tcp_get("ActiveOpens"),
        half_open_drop: tcpext_get("TCPReqQFullDrop"),
        listen_drop: tcpext_get("ListenDrops"),
        listen_drop_q0: tcpext_get("ListenOverflows"),
    }
}

fn format_speed(speed_bps: u64) -> String {
    if speed_bps == 0 {
        return "0".into();
    }
    let mbps = speed_bps / 1_000_000;
    if mbps >= 1000 && mbps % 1000 == 0 {
        format!("{}Gb", mbps / 1000)
    } else {
        format!("{}Mb", mbps)
    }
}

fn format_duplex(duplex: u8) -> &'static str {
    match duplex {
        DUPLEX_FULL => "full",
        DUPLEX_HALF => "half",
        _ => "unkn",
    }
}

fn calc_util(rbytes: u64, wbytes: u64, dt: f64, speed_bps: u64, duplex: u8) -> (f64, f64, f64) {
    if speed_bps == 0 || dt <= 0.0 {
        return (0.0, 0.0, 0.0);
    }
    let max_bytes = (speed_bps as f64 / 8.0) * dt;
    let r_util = ((rbytes as f64 / max_bytes) * 100.0).min(100.0);
    let w_util = ((wbytes as f64 / max_bytes) * 100.0).min(100.0);
    let total_util = if duplex == DUPLEX_HALF {
        (((rbytes as f64 + wbytes as f64) / max_bytes) * 100.0)
            .min(100.0)
    } else {
        r_util.max(w_util)
    };
    (total_util, r_util, w_util)
}

fn time_label() -> String {
    let secs = now_secs() as u64;
    let sod = secs % 86_400;
    format!("{:02}:{:02}:{:02}", sod / 3600, (sod % 3600) / 60, sod % 60)
}

fn main() {
    let args = parse_args();
    unsafe {
        signal(SIGCONT, handle_sigcont as *const () as sighandler_t);
    }

    let sock = unsafe { socket(AF_INET, SOCK_DGRAM, 0) };
    if sock < 0 {
        eprintln!("nicstat: failed to open socket");
        process::exit(2);
    }

    let extended = args.extended || args.all;
    let show_tcp = args.tcp || args.all;
    let show_udp = args.udp || args.all;

    let style = if args.summary {
        OutputStyle::Summary
    } else if extended && args.parseable {
        OutputStyle::ExtendedParseable
    } else if args.parseable {
        OutputStyle::Parseable
    } else if extended && args.util_split {
        OutputStyle::ExtendedUtil
    } else if extended {
        OutputStyle::Extended
    } else if args.util_split {
        OutputStyle::FullUtil
    } else {
        OutputStyle::Full
    };

    let (runit_1, wunit_1, runit_2, wunit_2, scale) = if args.mbps {
        ("rMbps", "wMbps", "RdMbps", "WrMbps", 8.0 / 1_000_000.0)
    } else {
        ("rKB/s", "wKB/s", "RdKB", "WrKB", 1.0 / 1024.0)
    };

    let tracked: HashSet<String> = args.interfaces.iter().cloned().collect();
    let overrides = parse_speed_overrides(&args.speeds);
    let boot_time = fetch_boot_time();

    let mut nics: Vec<NicData> = Vec::new();
    let mut snmp = File::open("/proc/net/snmp").ok().map(BufReader::new);
    let mut netstat = File::open("/proc/net/netstat").ok().map(BufReader::new);

    let mut ip_old = IpStats {
        timestamp: boot_time,
        ..Default::default()
    };

    let mut tcp_old = TcpStats {
        timestamp: boot_time,
        ..Default::default()
    };
    let mut udp_old = UdpStats {
        timestamp: boot_time,
        ..Default::default()
    };

    let max_loops = match args.count {
        Some(c) => c,
        None if args.interval == 1 && !args.has_positional_args => 1,
        None => u64::MAX,
    };

    let mut line_count = 0usize;

    for iteration in 0..max_loops {
        if iteration > 0 {
            thread::sleep(Duration::from_secs(args.interval));
        }

        if CAUGHT_CONT.swap(false, Ordering::SeqCst) {
            line_count = 0;
        }

        update_nics(
            sock,
            &mut nics,
            &tracked,
            args.nonlocal,
            args.list,
            &overrides,
        );

        if args.list {
            println!("{:<12} {:<8} {:<8} {:<6}", "Int", "Loopback", "State", "Speed");
            for nic in nics.iter().filter(|n| n.report) {
                println!(
                    "{:<12} {:<8} {:<8} {:<6}",
                    nic.name,
                    if nic.is_loopback { "Yes" } else { "No" },
                    if nic.is_up { "up" } else { "down" },
                    format_speed(nic.speed_bps)
                );
            }
            break;
        }

        for nic in nics.iter_mut().filter(|n| n.report && n.old.timestamp == 0.0) {
            nic.old.timestamp = boot_time;
        }

        let t_str = time_label();

        if show_tcp || show_udp {
            if let Some(ns) = netstat.as_mut() {
                let ip_new = read_ip_stats(ns);
                let dt = (ip_new.timestamp - ip_old.timestamp).max(0.001);
                let kb = |new: u64, old: u64| new.saturating_sub(old) as f64 / 1024.0 / dt;
                println!(
                    "{t_str} IP:  InKB/s={:.2} OutKB/s={:.2}",
                    kb(ip_new.in_octets, ip_old.in_octets),
                    kb(ip_new.out_octets, ip_old.out_octets),
                );
                ip_old = ip_new;
            }
        }

        if show_tcp {
            if let (Some(s), Some(ns)) = (snmp.as_mut(), netstat.as_mut()) {
                let tcp_new = read_tcp_stats(s, ns);
                let dt = (tcp_new.timestamp - tcp_old.timestamp).max(0.001);
                let in_seg = (tcp_new.in_data_inorder_segs.saturating_sub(tcp_old.in_data_inorder_segs) as f64) / dt;
                let out_seg = (tcp_new.out_data_segs.saturating_sub(tcp_old.out_data_segs) as f64) / dt;
                println!(
                    "{t_str} TCP: InSeg/s={in_seg:.2} OutSeg/s={out_seg:.2} ActOpen/s={:.2} PasOpen/s={:.2}",
                    (tcp_new.active_opens.saturating_sub(tcp_old.active_opens) as f64) / dt,
                    (tcp_new.passive_opens.saturating_sub(tcp_old.passive_opens) as f64) / dt,
                );
                tcp_old = tcp_new;
            }
        }

        if show_udp {
            if let Some(s) = snmp.as_mut() {
                let udp_new = read_udp_stats(s);
                let dt = (udp_new.timestamp - udp_old.timestamp).max(0.001);
                let in_dg = (udp_new.in_datagrams.saturating_sub(udp_old.in_datagrams) as f64) / dt;
                let out_dg = (udp_new.out_datagrams.saturating_sub(udp_old.out_datagrams) as f64) / dt;
                let in_err = (udp_new.in_errors.saturating_sub(udp_old.in_errors) as f64) / dt;
                let out_err = (udp_new.out_errors.saturating_sub(udp_old.out_errors) as f64) / dt;
                println!(
                    "{t_str} UDP: InDG/s={in_dg:.2} OutDG/s={out_dg:.2} InErr/s={in_err:.2} OutErr/s={out_err:.2}"
                );
                udp_old = udp_new;
            }
        }

        if line_count == 0 && !matches!(style, OutputStyle::Parseable | OutputStyle::ExtendedParseable) {
            match style {
                OutputStyle::Full => println!(
                    "{:>8} {:>8} {:>8} {:>8} {:>8} {:>8} {:>7} {:>7} {:>6}",
                    "Time", "Int", runit_1, wunit_1, "rPk/s", "wPk/s", "rAvs", "wAvs", "%Util"
                ),
                OutputStyle::FullUtil => println!(
                    "{:>8} {:>8} {:>8} {:>8} {:>8} {:>8} {:>7} {:>7} {:>6} {:>6}",
                    "Time", "Int", runit_1, wunit_1, "rPk/s", "wPk/s", "rAvs", "wAvs", "%rUtil", "%wUtil"
                ),
                OutputStyle::Summary => println!(
                    "{:>8} {:>8} {:>10} {:>10}",
                    "Time", "Int", runit_2, wunit_2
                ),
                OutputStyle::Extended => println!(
                    "{:>8} {:>8} {:>8} {:>8} {:>8} {:>8} {:>6} {:>6} {:>6} {:>6} {:>6}",
                    "Time", "Int", runit_1, wunit_1, "rPk/s", "wPk/s", "InErr", "OutErr", "Coll", "Sat", "%Util"
                ),
                OutputStyle::ExtendedUtil => println!(
                    "{:>8} {:>8} {:>8} {:>8} {:>8} {:>8} {:>6} {:>6} {:>6} {:>6} {:>6} {:>6}",
                    "Time", "Int", runit_1, wunit_1, "rPk/s", "wPk/s", "InErr", "OutErr", "Coll", "Sat", "%rUtil", "%wUtil"
                ),
                _ => {}
            }
        }

        for nic in nics.iter().filter(|n| n.report) {
            let dt = (nic.new.timestamp - nic.old.timestamp).max(0.001);
            let drbytes = nic.new.rbytes.saturating_sub(nic.old.rbytes);
            let dwbytes = nic.new.wbytes.saturating_sub(nic.old.wbytes);
            let drpkts = nic.new.rpackets.saturating_sub(nic.old.rpackets);
            let dwpkts = nic.new.wpackets.saturating_sub(nic.old.wpackets);

            if args.skip_zero && drbytes == 0 && dwbytes == 0 && drpkts == 0 && dwpkts == 0 {
                continue;
            }

            let r_rate = (drbytes as f64) * scale / dt;
            let w_rate = (dwbytes as f64) * scale / dt;
            let r_pks = (drpkts as f64) / dt;
            let w_pks = (dwpkts as f64) / dt;
            let r_avs = if drpkts > 0 { drbytes as f64 / drpkts as f64 } else { 0.0 };
            let w_avs = if dwpkts > 0 { dwbytes as f64 / dwpkts as f64 } else { 0.0 };
            let (util, r_util, w_util) = calc_util(drbytes, dwbytes, dt, nic.speed_bps, nic.duplex);

            let ierr = (nic.new.ierr.saturating_sub(nic.old.ierr) as f64) / dt;
            let oerr = (nic.new.oerr.saturating_sub(nic.old.oerr) as f64) / dt;
            let coll = (nic.new.coll.saturating_sub(nic.old.coll) as f64) / dt;
            let sat = (nic.new.sat.saturating_sub(nic.old.sat) as f64) / dt;

            match style {
                OutputStyle::Full => println!(
                    "{:>8} {:>8} {:>8.2} {:>8.2} {:>8.2} {:>8.2} {:>7.1} {:>7.1} {:>6.2}",
                    t_str, nic.name, r_rate, w_rate, r_pks, w_pks, r_avs, w_avs, util
                ),
                OutputStyle::FullUtil => println!(
                    "{:>8} {:>8} {:>8.2} {:>8.2} {:>8.2} {:>8.2} {:>7.1} {:>7.1} {:>6.2} {:>6.2}",
                    t_str, nic.name, r_rate, w_rate, r_pks, w_pks, r_avs, w_avs, r_util, w_util
                ),
                OutputStyle::Summary => println!(
                    "{:>8} {:>8} {:>10.2} {:>10.2}",
                    t_str,
                    nic.name,
                    (drbytes as f64) * scale,
                    (dwbytes as f64) * scale
                ),
                OutputStyle::Extended => println!(
                    "{:>8} {:>8} {:>8.2} {:>8.2} {:>8.2} {:>8.2} {:>6.2} {:>6.2} {:>6.2} {:>6.2} {:>6.2}",
                    t_str, nic.name, r_rate, w_rate, r_pks, w_pks, ierr, oerr, coll, sat, util
                ),
                OutputStyle::ExtendedUtil => println!(
                    "{:>8} {:>8} {:>8.2} {:>8.2} {:>8.2} {:>8.2} {:>6.2} {:>6.2} {:>6.2} {:>6.2} {:>6.2} {:>6.2}",
                    t_str, nic.name, r_rate, w_rate, r_pks, w_pks, ierr, oerr, coll, sat, r_util, w_util
                ),
                OutputStyle::Parseable => println!(
                    "{}:{}:{:.2}:{:.2}:{:.2}:{:.2}:{:.2}:{}:{}",
                    nic.new.timestamp as u64,
                    nic.name,
                    r_rate,
                    w_rate,
                    r_pks,
                    w_pks,
                    util,
                    format_speed(nic.speed_bps),
                    format_duplex(nic.duplex)
                ),
                OutputStyle::ExtendedParseable => println!(
                    "{}:{}:{:.2}:{:.2}:{:.2}:{:.2}:{:.2}:{:.2}:{:.2}:{:.2}:{:.2}:{}:{}",
                    nic.new.timestamp as u64,
                    nic.name,
                    r_rate,
                    w_rate,
                    r_pks,
                    w_pks,
                    ierr,
                    oerr,
                    coll,
                    sat,
                    util,
                    format_speed(nic.speed_bps),
                    format_duplex(nic.duplex)
                ),
            }

            line_count = (line_count + 1) % PAGE_SIZE;
        }
    }

    unsafe {
        libc::close(sock);
    }
}
