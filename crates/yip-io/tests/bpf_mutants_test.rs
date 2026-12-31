//! The XDP redirect programs run over synthetic frames in a small eBPF
//! interpreter (only the opcodes the assemblers emit), so every frame the
//! data path should take or pass is checked without loading anything into
//! the kernel (#531). The kernel verifier's own run is the root-only
//! `filtered_programs_pass_the_verifier` in `bpf_test.rs`.

// AF_XDP and eBPF are Linux-only.
#![cfg(target_os = "linux")]

use std::collections::HashSet;

use yip_io::bpf::{
    bpf_prog_assemble_xdp, bpf_prog_assemble_xdp_filtered, bpf_prog_assemble_xdp_max_len, BpfInsn,
    XdpFilterSpec, XDP_REDIRECT_MAX_FRAME_DEFAULT,
};

const PORT: u16 = 4529;
const XSK: i32 = 3;
const MAC_MAP: i32 = 4;
const V4_MAP: i32 = 5;
const V6_MAP: i32 = 6;
const QUEUE: u32 = 2;
const MAX_FRAME: u32 = 600;

const OUR_MAC: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
const LOCAL_V4: [u8; 4] = [192, 0, 2, 1];
const OTHER_V4: [u8; 4] = [192, 0, 2, 9];
const LOCAL_V6: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const OTHER_V6: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9];

// Address regions of the interpreter's memory.
const PKT: u64 = 0x1_0000_0000;
const CTX: u64 = 0x2_0000_0000;
const STACK: u64 = 0x3_0000_0000; // grows down from STACK + 512
const VALUE: u64 = 0x4_0000_0000; // looked-up map values
const MAP: u64 = 0x5_0000_0000; // map references (BPF_PSEUDO_MAP_FD)

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Pass,
    Redirect,
    Drop,
}

struct Maps {
    v4: HashSet<[u8; 4]>,
    v6: HashSet<[u8; 16]>,
    mac: [u8; 8],
}

impl Maps {
    fn ours() -> Self {
        let mut mac = [0u8; 8];
        mac[..6].copy_from_slice(&OUR_MAC);
        Self {
            v4: HashSet::from([LOCAL_V4]),
            v6: HashSet::from([LOCAL_V6]),
            mac,
        }
    }
}

struct Vm<'a> {
    pkt: &'a [u8],
    /// What `bpf_xdp_get_buff_len` answers: the whole frame, of which `pkt`
    /// is the first buffer.
    buff_len: u64,
    maps: &'a Maps,
    stack: [u8; 512],
    values: Vec<Vec<u8>>,
    reg: [Option<u64>; 11],
}

impl Vm<'_> {
    fn r(&self, r: u8) -> u64 {
        self.reg[usize::from(r)].unwrap_or_else(|| panic!("r{r} read before it is set"))
    }

    fn load(&self, addr: u64, size: usize) -> u64 {
        let bytes: Vec<u8> = if (PKT..CTX).contains(&addr) {
            let at = (addr - PKT) as usize;
            assert!(
                at + size <= self.pkt.len(),
                "packet read {at}+{size} out of bounds"
            );
            self.pkt[at..at + size].to_vec()
        } else if (CTX..STACK).contains(&addr) {
            // struct xdp_md: data, data_end, data_meta, ingress_ifindex,
            // rx_queue_index (the kernel turns data loads into pointers).
            assert_eq!(size, 4, "xdp_md fields are 32-bit");
            return match addr - CTX {
                0 => PKT,
                4 => PKT + self.pkt.len() as u64,
                16 => u64::from(QUEUE),
                off => panic!("xdp_md offset {off}"),
            };
        } else if (STACK..VALUE).contains(&addr) {
            let at = (addr - STACK) as usize;
            assert!(at + size <= 512, "stack read out of bounds");
            self.stack[at..at + size].to_vec()
        } else if (VALUE..MAP).contains(&addr) {
            let v = &self.values[((addr - VALUE) >> 16) as usize];
            let at = (addr & 0xffff) as usize;
            assert!(at + size <= v.len(), "map value read out of bounds");
            v[at..at + size].to_vec()
        } else {
            panic!("load from {addr:#x}");
        };
        let mut b = [0u8; 8];
        b[..size].copy_from_slice(&bytes);
        u64::from_ne_bytes(b)
    }

    fn store_w(&mut self, addr: u64, v: u32) {
        assert!((STACK..VALUE).contains(&addr), "store to {addr:#x}");
        let at = (addr - STACK) as usize;
        assert!(at + 4 <= 512, "stack write out of bounds");
        self.stack[at..at + 4].copy_from_slice(&v.to_ne_bytes());
    }

    fn key(&self, addr: u64, len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| self.load(addr + i as u64, 1) as u8)
            .collect()
    }

    fn lookup(&mut self, map: u64, key: u64) -> u64 {
        let found: Option<Vec<u8>> = match map - MAP {
            m if m == V4_MAP as u64 => {
                let k: [u8; 4] = self.key(key, 4).try_into().unwrap();
                self.maps.v4.contains(&k).then(|| vec![1, 0, 0, 0])
            }
            m if m == V6_MAP as u64 => {
                let k: [u8; 16] = self.key(key, 16).try_into().unwrap();
                self.maps.v6.contains(&k).then(|| vec![1, 0, 0, 0])
            }
            m if m == MAC_MAP as u64 => {
                // An array of one entry.
                let k = self.key(key, 4);
                (k == [0; 4]).then(|| self.maps.mac.to_vec())
            }
            m => panic!("lookup in map fd {m}"),
        };
        match found {
            Some(v) => {
                self.values.push(v);
                VALUE + (((self.values.len() - 1) as u64) << 16)
            }
            None => 0,
        }
    }

    fn run(mut self, prog: &[BpfInsn]) -> Verdict {
        self.reg[1] = Some(CTX);
        self.reg[10] = Some(STACK + 512);
        let mut redirected = false;
        let mut pc = 0usize;
        for _ in 0..10_000 {
            let i = *prog
                .get(pc)
                .unwrap_or_else(|| panic!("pc {pc} outside the program"));
            let (dst, src) = (i.regs & 0x0f, i.regs >> 4);
            let imm = i64::from(i.imm) as u64;
            let mut next = pc + 1;
            let jump = |taken: bool| {
                if taken {
                    usize::try_from(pc as i64 + 1 + i64::from(i.off)).expect("jump before start")
                } else {
                    pc + 1
                }
            };
            match i.code {
                0xbf => self.reg[dst as usize] = Some(self.r(src)),
                0xb7 => self.reg[dst as usize] = Some(imm),
                0x07 => self.reg[dst as usize] = Some(self.r(dst).wrapping_add(imm)),
                0x0f => self.reg[dst as usize] = Some(self.r(dst).wrapping_add(self.r(src))),
                0x57 => self.reg[dst as usize] = Some(self.r(dst) & imm),
                0x67 => self.reg[dst as usize] = Some(self.r(dst) << (imm & 63)),
                0x61 | 0x69 | 0x71 => {
                    let size = match i.code {
                        0x61 => 4,
                        0x69 => 2,
                        _ => 1,
                    };
                    let addr = self.r(src).wrapping_add(i64::from(i.off) as u64);
                    self.reg[dst as usize] = Some(self.load(addr, size));
                }
                0x62 => {
                    let addr = self.r(dst).wrapping_add(i64::from(i.off) as u64);
                    self.store_w(addr, i.imm as u32);
                }
                0x18 => {
                    assert_eq!(src, 1, "only BPF_PSEUDO_MAP_FD loads");
                    let hi = prog[pc + 1];
                    assert_eq!((hi.code, hi.regs, hi.off, hi.imm), (0, 0, 0, 0));
                    self.reg[dst as usize] = Some(MAP + i.imm as u32 as u64);
                    next = pc + 2;
                }
                0x05 => next = jump(true),
                0x15 => next = jump(self.r(dst) == imm),
                0x55 => next = jump(self.r(dst) != imm),
                0x5d => next = jump(self.r(dst) != self.r(src)),
                0x2d => next = jump(self.r(dst) > self.r(src)),
                0x25 => {
                    assert!(i.imm >= 0, "jgt_imm with a sign-extended immediate");
                    next = jump(self.r(dst) > imm);
                }
                0x85 => {
                    let r0 = match i.imm {
                        1 => self.lookup(self.r(1), self.r(2)),
                        51 => {
                            assert_eq!(self.r(1), MAP + XSK as u64, "redirect to the XSK map");
                            assert_eq!(self.r(2), u64::from(QUEUE), "keyed by the RX queue");
                            assert_eq!(self.r(3), 2, "XDP_PASS when the queue has no socket");
                            redirected = true;
                            4 // XDP_REDIRECT
                        }
                        188 => {
                            assert_eq!(self.r(1), CTX, "bpf_xdp_get_buff_len(ctx)");
                            self.buff_len
                        }
                        f => panic!("helper {f}"),
                    };
                    // Helper calls clobber r1-r5.
                    self.reg[1..=5].fill(None);
                    self.reg[0] = Some(r0);
                }
                0x95 => {
                    return match self.r(0) {
                        2 => Verdict::Pass,
                        1 if !redirected => Verdict::Drop,
                        4 if redirected => Verdict::Redirect,
                        r0 => panic!("exit with r0 = {r0:#x}"),
                    };
                }
                code => panic!("opcode {code:#04x} at {pc}"),
            }
            pc = next;
        }
        panic!("program does not end");
    }
}

fn run(prog: &[BpfInsn], frame: &[u8]) -> Verdict {
    run_mb(prog, frame, frame.len())
}

/// Run over a multi-buffer frame of `total` bytes whose first buffer is
/// `first`.
fn run_mb(prog: &[BpfInsn], first: &[u8], total: usize) -> Verdict {
    let maps = Maps::ours();
    Vm {
        pkt: first,
        buff_len: total as u64,
        maps: &maps,
        stack: [0; 512],
        values: Vec::new(),
        reg: [None; 11],
    }
    .run(prog)
}

// ---- Frames ----

fn eth(dst_mac: [u8; 6], ethertype: u16) -> Vec<u8> {
    let mut f = dst_mac.to_vec();
    f.extend_from_slice(&[0x02, 0, 0, 0, 0, 0x99]);
    f.extend_from_slice(&ethertype.to_be_bytes());
    f
}

fn udp(dport: u16, payload: usize) -> Vec<u8> {
    let mut u = 40000u16.to_be_bytes().to_vec();
    u.extend_from_slice(&dport.to_be_bytes());
    u.extend_from_slice(&((8 + payload) as u16).to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.extend(std::iter::repeat_n(0xab, payload));
    u
}

struct V4 {
    mac: [u8; 6],
    src: [u8; 4],
    dst: [u8; 4],
    proto: u8,
    frag: u16,
    options: usize, // 32-bit words of IP options
    dport: u16,
    payload: usize,
}

impl Default for V4 {
    fn default() -> Self {
        Self {
            mac: OUR_MAC,
            src: [198, 51, 100, 7],
            dst: LOCAL_V4,
            proto: 17,
            frag: 0,
            options: 0,
            dport: PORT,
            payload: 32,
        }
    }
}

impl V4 {
    fn frame(&self) -> Vec<u8> {
        let mut f = eth(self.mac, 0x0800);
        f.push(0x45 + self.options as u8);
        f.push(0);
        f.extend_from_slice(&[0, 0, 0, 0]); // total length, id
        f.extend_from_slice(&self.frag.to_be_bytes());
        f.extend_from_slice(&[64, self.proto, 0, 0]);
        f.extend_from_slice(&self.src);
        f.extend_from_slice(&self.dst);
        // Options: the bytes a fixed 20-byte header would take for the UDP
        // ports, set so that reading them there would see `PORT`.
        for _ in 0..self.options {
            f.extend_from_slice(&PORT.to_be_bytes());
            f.extend_from_slice(&PORT.to_be_bytes());
        }
        f.extend(udp(self.dport, self.payload));
        f
    }
}

struct V6 {
    mac: [u8; 6],
    src: [u8; 16],
    dst: [u8; 16],
    next: u8,
    dport: u16,
}

impl Default for V6 {
    fn default() -> Self {
        Self {
            mac: OUR_MAC,
            src: [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7],
            dst: LOCAL_V6,
            next: 17,
            dport: PORT,
        }
    }
}

impl V6 {
    fn frame(&self) -> Vec<u8> {
        let mut f = eth(self.mac, 0x86dd);
        f.extend_from_slice(&[0x60, 0, 0, 0, 0, 40, self.next, 64]);
        f.extend_from_slice(&self.src);
        f.extend_from_slice(&self.dst);
        f.extend(udp(self.dport, 32));
        f
    }
}

fn spec(v4: bool, v6: bool) -> XdpFilterSpec {
    XdpFilterSpec {
        listen_port: PORT,
        xsk_map_fd: XSK,
        mac_map_fd: MAC_MAP,
        local_v4_fd: v4.then_some(V4_MAP),
        local_v6_fd: v6.then_some(V6_MAP),
        max_frame: MAX_FRAME,
        frags: false,
        linear_only: false,
    }
}

/// Each byte position of the MAC compared in turn.
fn other_macs() -> Vec<[u8; 6]> {
    (0..6)
        .map(|i| {
            let mut m = OUR_MAC;
            m[i] ^= 0x80;
            m
        })
        .collect()
}

/// Frames both program kinds treat alike (no address or MAC filtering).
fn check_common(prog: &[BpfInsn], v4: bool, v6: bool, max_frame: usize) {
    use Verdict::{Pass, Redirect};
    let take = |on: bool| if on { Redirect } else { Pass };

    // IPv4.
    assert_eq!(run(prog, &V4::default().frame()), take(v4), "v4 to us");
    let opts = V4 {
        options: 2,
        ..V4::default()
    };
    assert_eq!(run(prog, &opts.frame()), take(v4), "v4 with options");
    let opts_wrong_port = V4 {
        options: 2,
        dport: PORT + 1,
        ..V4::default()
    };
    assert_eq!(
        run(prog, &opts_wrong_port.frame()),
        Pass,
        "UDP after the options"
    );
    for (what, f) in [
        (
            "wrong port",
            V4 {
                dport: PORT + 1,
                ..V4::default()
            },
        ),
        (
            "TCP",
            V4 {
                proto: 6,
                ..V4::default()
            },
        ),
        (
            "MF",
            V4 {
                frag: 0x2000,
                ..V4::default()
            },
        ),
        (
            "fragment offset",
            V4 {
                frag: 0x0001,
                ..V4::default()
            },
        ),
        (
            "fragment offset high bit",
            V4 {
                frag: 0x1000,
                ..V4::default()
            },
        ),
    ] {
        assert_eq!(run(prog, &f.frame()), Pass, "v4 {what}");
    }
    // DF is not a fragment.
    let df = V4 {
        frag: 0x4000,
        ..V4::default()
    };
    assert_eq!(run(prog, &df.frame()), take(v4), "v4 DF");

    // IPv6.
    assert_eq!(run(prog, &V6::default().frame()), take(v6), "v6 to us");
    for (what, f) in [
        (
            "wrong port",
            V6 {
                dport: PORT + 1,
                ..V6::default()
            },
        ),
        (
            "extension header",
            V6 {
                next: 0,
                ..V6::default()
            },
        ),
        (
            "TCP",
            V6 {
                next: 6,
                ..V6::default()
            },
        ),
    ] {
        assert_eq!(run(prog, &f.frame()), Pass, "v6 {what}");
    }

    // Other ethertypes and truncated frames are passed, never read past
    // their end.
    let mut arp = eth(OUR_MAC, 0x0806);
    arp.extend_from_slice(&[0; 28]);
    assert_eq!(run(prog, &arp), Pass, "ARP");
    let v4f = V4::default().frame();
    let v6f = V6::default().frame();
    for cut in [0, 1, 13, 14, 20, 33, 41] {
        assert_eq!(run(prog, &v4f[..cut]), Pass, "v4 cut to {cut}");
    }
    for cut in [14, 40, 54, 61] {
        assert_eq!(run(prog, &v6f[..cut]), Pass, "v6 cut to {cut}");
    }
    // The UDP header after the options must be in the frame too.
    let long_ihl = V4 {
        options: 10,
        payload: 0,
        ..V4::default()
    }
    .frame();
    assert_eq!(
        run(prog, &long_ihl[..long_ihl.len() - 1]),
        Pass,
        "v4 UDP header cut"
    );
    assert_eq!(run(prog, &long_ihl), take(v4), "v4 IHL 15");

    // Up to `max_frame` is taken; longer is passed.
    let at_max = V4 {
        payload: max_frame - 42,
        ..V4::default()
    }
    .frame();
    assert_eq!(at_max.len(), max_frame);
    assert_eq!(run(prog, &at_max), take(v4), "v4 at max_frame");
    let over = V4 {
        payload: max_frame - 41,
        ..V4::default()
    }
    .frame();
    assert_eq!(run(prog, &over), Pass, "v4 over max_frame");
}

#[test]
fn filtered_program_takes_only_our_frames() {
    use Verdict::{Pass, Redirect};
    for (v4, v6) in [(true, true), (true, false), (false, true)] {
        let prog = bpf_prog_assemble_xdp_filtered(&spec(v4, v6));
        check_common(&prog, v4, v6, MAX_FRAME as usize);
        let take = |on: bool| if on { Redirect } else { Pass };
        let to_v4 = V4 {
            dst: OTHER_V4,
            ..V4::default()
        };
        assert_eq!(run(&prog, &to_v4.frame()), Pass, "v4 to another address");
        let to_v6 = V6 {
            dst: OTHER_V6,
            ..V6::default()
        };
        assert_eq!(run(&prog, &to_v6.frame()), Pass, "v6 to another address");
        for mac in other_macs() {
            let f4 = V4 {
                mac,
                ..V4::default()
            };
            assert_eq!(run(&prog, &f4.frame()), Pass, "v4 to MAC {mac:x?}");
            let f6 = V6 {
                mac,
                ..V6::default()
            };
            assert_eq!(run(&prog, &f6.frame()), Pass, "v6 to MAC {mac:x?}");
        }
        // Still ours after another frame's lookups.
        assert_eq!(run(&prog, &V6::default().frame()), take(v6));
    }
}

#[test]
fn filtered_program_passes_or_drops_martian_and_own_sources() {
    use Verdict::{Drop, Pass, Redirect};
    for frags in [false, true] {
        let prog = bpf_prog_assemble_xdp_filtered(&XdpFilterSpec {
            frags,
            ..spec(true, true)
        });
        let v4 = |src: [u8; 4]| {
            run(
                &prog,
                &V4 {
                    src,
                    ..V4::default()
                }
                .frame(),
            )
        };
        // The kernel drops and counts these itself: passed to it.
        for m in [
            [0, 0, 0, 0],
            [0, 9, 9, 9],
            [127, 0, 0, 1],
            [127, 255, 255, 254],
            LOCAL_V4,
        ] {
            assert_eq!(v4(m), Pass, "v4 from {m:?}");
        }
        // The kernel would accept class E sources: dropped here, with
        // multicast and the limited broadcast.
        for m in [
            [224, 0, 0, 1],
            [239, 1, 2, 3],
            [240, 0, 0, 1],
            [255, 255, 255, 255],
        ] {
            assert_eq!(v4(m), Drop, "v4 from {m:?}");
        }
        for ok in [
            [1, 0, 0, 0],
            [126, 255, 255, 255],
            [128, 0, 0, 1],
            [223, 255, 255, 255],
            OTHER_V4,
        ] {
            assert_eq!(v4(ok), Redirect, "v4 from {ok:?}");
        }
        let v6 = |src: [u8; 16]| {
            run(
                &prog,
                &V6 {
                    src,
                    ..V6::default()
                }
                .frame(),
            )
        };
        let mut loopback = [0u8; 16];
        loopback[15] = 1;
        let mut mapped = [0u8; 16];
        mapped[10..].copy_from_slice(&[0xff, 0xff, 10, 0, 0, 1]);
        let mut compat = [0u8; 16];
        compat[12..].copy_from_slice(&[10, 0, 0, 1]);
        let mut mcast = [0u8; 16];
        mcast[0] = 0xff;
        mcast[15] = 1;
        for (what, m) in [
            ("unspecified", [0u8; 16]),
            ("loopback", loopback),
            ("v4-mapped", mapped),
            ("v4-compatible", compat),
            ("multicast", mcast),
            ("own", LOCAL_V6),
        ] {
            assert_eq!(v6(m), Drop, "v6 from {what}");
        }
        // Just outside ::/80 in each of the three words checked, and
        // just below multicast.
        let mut ok = Vec::new();
        for at in [3usize, 7, 9] {
            let mut a = [0u8; 16];
            a[at] = 1;
            ok.push(a);
        }
        let mut fe = [0u8; 16];
        fe[0] = 0xfe;
        ok.push(fe);
        ok.push(OTHER_V6);
        for a in ok {
            assert_eq!(v6(a), Redirect, "v6 from {a:x?}");
        }
    }
    let gt = BpfInsn::jgt_imm(4, 223, 5);
    assert_eq!((gt.code, gt.regs, gt.off, gt.imm), (0x25, 0x04, 5, 223));
}

#[test]
fn frags_program_takes_the_same_single_buffer_frames() {
    for (v4, v6) in [(true, true), (true, false), (false, true)] {
        let prog = bpf_prog_assemble_xdp_filtered(&XdpFilterSpec {
            frags: true,
            ..spec(v4, v6)
        });
        check_common(&prog, v4, v6, MAX_FRAME as usize);
    }
}

#[test]
fn frags_program_bounds_the_whole_frame_not_its_first_buffer() {
    use Verdict::{Pass, Redirect};
    let frags = bpf_prog_assemble_xdp_filtered(&XdpFilterSpec {
        frags: true,
        ..spec(true, true)
    });
    let single = bpf_prog_assemble_xdp_filtered(&spec(true, true));
    // The headers in the first buffer, the rest in fragments.
    let f4 = V4 {
        payload: 100,
        ..V4::default()
    }
    .frame();
    let f6 = V6::default().frame();
    let max = MAX_FRAME as usize;
    for (what, f) in [("v4", &f4), ("v6", &f6)] {
        assert_eq!(run_mb(&frags, f, max), Redirect, "{what} at max_frame");
        assert_eq!(run_mb(&frags, f, max + 1), Pass, "{what} over max_frame");
        assert_eq!(run_mb(&frags, f, f.len()), Redirect, "{what} single buffer");
        // The single-buffer program sees only the first buffer: it never
        // calls the helper (the interpreter would panic on a missing
        // stub otherwise, and the bound would not hold).
        assert_eq!(run_mb(&single, f, max + 1), Redirect, "{what} single");
    }
    // A first buffer shorter than the headers is passed, whatever the
    // whole frame's length.
    assert_eq!(run_mb(&frags, &f4[..30], 200), Pass, "v4 headers split");
    assert_eq!(run_mb(&frags, &f6[..50], 200), Pass, "v6 headers split");
    // The helper result is compared unsigned: a huge length passes.
    assert_eq!(run_mb(&frags, &f4, usize::MAX), Pass, "huge");
    // The frags program calls the helper first, on the context.
    assert_eq!(frags[1], BpfInsn::call_helper(188));
    assert!(!single.iter().any(|i| i.code == 0x85 && i.imm == 188));
}

#[test]
fn a_frags_program_for_single_buffer_sockets_passes_fragmented_frames() {
    use Verdict::{Pass, Redirect};
    let linear = bpf_prog_assemble_xdp_filtered(&XdpFilterSpec {
        frags: true,
        linear_only: true,
        ..spec(true, true)
    });
    let sg = bpf_prog_assemble_xdp_filtered(&XdpFilterSpec {
        frags: true,
        ..spec(true, true)
    });
    let f4 = V4 {
        payload: 100,
        ..V4::default()
    }
    .frame();
    let f6 = V6::default().frame();
    for (what, f) in [("v4", &f4), ("v6", &f6)] {
        // All in one buffer: taken by both.
        assert_eq!(run_mb(&linear, f, f.len()), Redirect, "{what} linear");
        assert_eq!(run_mb(&sg, f, f.len()), Redirect, "{what} linear, sg");
        // One byte in a fragment, well under max_frame: passed for single-
        // buffer sockets, taken for multi-buffer ones.
        assert_eq!(run_mb(&linear, f, f.len() + 1), Pass, "{what} fragmented");
        assert_eq!(
            run_mb(&sg, f, f.len() + 1),
            Redirect,
            "{what} fragmented, sg"
        );
        // Over max_frame: passed by both, as before.
        assert_eq!(
            run_mb(&linear, f, MAX_FRAME as usize + 1),
            Pass,
            "{what} long"
        );
    }
    // The single-buffer program ignores the flag.
    assert_eq!(
        bpf_prog_assemble_xdp_filtered(&XdpFilterSpec {
            linear_only: true,
            ..spec(true, true)
        }),
        bpf_prog_assemble_xdp_filtered(&spec(true, true))
    );
}

#[test]
fn unfiltered_program_takes_every_frame_to_the_port() {
    use Verdict::Redirect;
    let prog = bpf_prog_assemble_xdp_max_len(PORT, XSK, MAX_FRAME);
    check_common(&prog, true, true, MAX_FRAME as usize);
    // No address or MAC filter.
    let f4 = V4 {
        dst: OTHER_V4,
        mac: [0xff; 6],
        ..V4::default()
    };
    assert_eq!(run(&prog, &f4.frame()), Redirect);
    let f6 = V6 {
        dst: OTHER_V6,
        mac: [0xff; 6],
        ..V6::default()
    };
    assert_eq!(run(&prog, &f6.frame()), Redirect);

    assert_eq!(XDP_REDIRECT_MAX_FRAME_DEFAULT, 2048 - 256);
    let default = bpf_prog_assemble_xdp(PORT, XSK);
    check_common(&default, true, true, 1792);
}

#[test]
fn instruction_encodings() {
    let jne = BpfInsn::jne_reg(1, 2, -3);
    assert_eq!((jne.code, jne.regs, jne.off, jne.imm), (0x5d, 0x21, -3, 0));
    let st = BpfInsn::st_mem_w(10, -4, 7);
    assert_eq!((st.code, st.regs, st.off, st.imm), (0x62, 0x0a, -4, 7));
    // BPF_LD | BPF_DW | BPF_IMM with BPF_PSEUDO_MAP_FD, then the zero half.
    let prog = bpf_prog_assemble_xdp_filtered(&spec(true, false));
    let at = prog.iter().position(|i| i.imm == V4_MAP).unwrap();
    assert_eq!(
        (prog[at].code, prog[at].regs, prog[at].off),
        (0x18, 0x11, 0)
    );
    assert_eq!(prog[at + 1], BpfInsn::new(0, 0, 0, 0, 0));
}

#[test]
fn attach_names_a_missing_interface() {
    use yip_io::bpf::XdpRedirectFilter;
    // Fails at the interface lookup, root or not, before any BPF call.
    let e = XdpRedirectFilter::try_attach("yipnosuch0", PORT, &[], 0, MAX_FRAME)
        .err()
        .expect("no such interface");
    assert!(e.to_string().starts_with("interface \"yipnosuch0\""), "{e}");
}
