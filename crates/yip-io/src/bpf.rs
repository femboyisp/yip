//! Self-contained eBPF XSK redirect driver and map loader.
//!
//! Provides a zero-dependency Linux eBPF/XDP driver using direct `bpf(2)` syscalls
//! to direct incoming tunnel UDP datagrams straight into AF_XDP rings (`BPF_MAP_TYPE_XSKMAP`)
//! at the NIC driver layer, bypassing `sk_buff` allocations.
//!
//! All raw syscalls and pointer manipulations are quarantined within this module,
//! with explicit `// SAFETY:` justifications on every unsafe block.

use std::ffi::CString;
use std::io;
use std::os::fd::RawFd;

/// Operational status of the opportunistic eBPF XDP filter attachment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BpfFilterStatus {
    /// Filter successfully loaded and attached to the network interface.
    Attached(RawFd),
    /// Unprivileged execution (missing `CAP_BPF` / `CAP_NET_ADMIN` / `EPERM`).
    FallbackUnprivileged,
    /// BPF or XDP unsupported on the interface or kernel.
    Unsupported,
}

// BPF syscall command constants
pub const BPF_MAP_CREATE: libc::c_int = 0;
pub const BPF_MAP_UPDATE_ELEM: libc::c_int = 2;
pub const BPF_MAP_DELETE_ELEM: libc::c_int = 3;
pub const BPF_PROG_LOAD: libc::c_int = 5;
pub const BPF_LINK_CREATE: libc::c_int = 28;

// BPF types
pub const BPF_MAP_TYPE_HASH: u32 = 1;
pub const BPF_MAP_TYPE_ARRAY: u32 = 2;
pub const BPF_MAP_TYPE_XSKMAP: u32 = 17;
pub const BPF_PROG_TYPE_XDP: u32 = 6;
pub const BPF_XDP: u32 = 37;

// BPF helper function IDs
pub const BPF_FUNC_MAP_LOOKUP_ELEM: i32 = 1;
pub const BPF_FUNC_REDIRECT_MAP: i32 = 51;

// XDP return actions
pub const XDP_PASS: i32 = 2;

// Pseudo map FD flag for BPF_LD_IMM64
pub const BPF_PSEUDO_MAP_FD: u8 = 1;

// eBPF instruction encoding constants
pub const BPF_LD: u8 = 0x00;
pub const BPF_LDX: u8 = 0x01;
pub const BPF_ST: u8 = 0x02;
pub const BPF_ALU64: u8 = 0x07;
pub const BPF_JMP: u8 = 0x05;

pub const BPF_W: u8 = 0x00;
pub const BPF_H: u8 = 0x08;
pub const BPF_B: u8 = 0x10;
pub const BPF_DW: u8 = 0x18;

pub const BPF_IMM: u8 = 0x00;
pub const BPF_MEM: u8 = 0x60;

pub const BPF_K: u8 = 0x00;
pub const BPF_X: u8 = 0x08;

pub const BPF_ADD: u8 = 0x00;
pub const BPF_AND: u8 = 0x50;
pub const BPF_LSH: u8 = 0x60;
pub const BPF_MOV: u8 = 0xb0;

pub const BPF_JA: u8 = 0x00;
pub const BPF_JEQ: u8 = 0x10;
pub const BPF_JGT: u8 = 0x20;
pub const BPF_JNE: u8 = 0x50;
pub const BPF_CALL: u8 = 0x80;
pub const BPF_EXIT: u8 = 0x90;

// Registers
pub const R0: u8 = 0;
pub const R1: u8 = 1;
pub const R2: u8 = 2;
pub const R3: u8 = 3;
pub const R4: u8 = 4;
pub const R5: u8 = 5;
pub const R6: u8 = 6;
pub const R7: u8 = 7;
pub const R8: u8 = 8;
pub const R10: u8 = 10;

/// 8-byte eBPF instruction binary layout matching Linux kernel ABI (`struct bpf_insn`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BpfInsn {
    pub code: u8,
    pub regs: u8, // (src_reg << 4) | (dst_reg & 0x0f)
    pub off: i16,
    pub imm: i32,
}

impl BpfInsn {
    pub const fn new(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Self {
        Self {
            code,
            regs: ((src & 0x0f) << 4) | (dst & 0x0f),
            off,
            imm,
        }
    }

    pub const fn mov64_reg(dst: u8, src: u8) -> Self {
        Self::new(BPF_ALU64 | BPF_MOV | BPF_X, dst, src, 0, 0)
    }

    pub const fn mov64_imm(dst: u8, imm: i32) -> Self {
        Self::new(BPF_ALU64 | BPF_MOV | BPF_K, dst, 0, 0, imm)
    }

    pub const fn add64_imm(dst: u8, imm: i32) -> Self {
        Self::new(BPF_ALU64 | BPF_ADD | BPF_K, dst, 0, 0, imm)
    }

    pub const fn add64_reg(dst: u8, src: u8) -> Self {
        Self::new(BPF_ALU64 | BPF_ADD | BPF_X, dst, src, 0, 0)
    }

    pub const fn and64_imm(dst: u8, imm: i32) -> Self {
        Self::new(BPF_ALU64 | BPF_AND | BPF_K, dst, 0, 0, imm)
    }

    pub const fn lsh64_imm(dst: u8, imm: i32) -> Self {
        Self::new(BPF_ALU64 | BPF_LSH | BPF_K, dst, 0, 0, imm)
    }

    pub const fn ja(off: i16) -> Self {
        Self::new(BPF_JMP | BPF_JA, 0, 0, off, 0)
    }

    pub const fn jeq_imm(dst: u8, imm: i32, off: i16) -> Self {
        Self::new(BPF_JMP | BPF_JEQ | BPF_K, dst, 0, off, imm)
    }

    pub const fn ldx_mem_w(dst: u8, src: u8, off: i16) -> Self {
        Self::new(BPF_LDX | BPF_MEM | BPF_W, dst, src, off, 0)
    }

    pub const fn ldx_mem_h(dst: u8, src: u8, off: i16) -> Self {
        Self::new(BPF_LDX | BPF_MEM | BPF_H, dst, src, off, 0)
    }

    pub const fn ldx_mem_b(dst: u8, src: u8, off: i16) -> Self {
        Self::new(BPF_LDX | BPF_MEM | BPF_B, dst, src, off, 0)
    }

    pub const fn jgt_reg(dst: u8, src: u8, off: i16) -> Self {
        Self::new(BPF_JMP | BPF_JGT | BPF_X, dst, src, off, 0)
    }

    pub const fn jne_imm(dst: u8, imm: i32, off: i16) -> Self {
        Self::new(BPF_JMP | BPF_JNE | BPF_K, dst, 0, off, imm)
    }

    /// `if dst != src goto +off` (64-bit registers).
    pub const fn jne_reg(dst: u8, src: u8, off: i16) -> Self {
        Self::new(BPF_JMP | BPF_JNE | BPF_X, dst, src, off, 0)
    }

    /// `*(u32 *)(dst + off) = imm`.
    pub const fn st_mem_w(dst: u8, off: i16, imm: i32) -> Self {
        Self::new(BPF_ST | BPF_MEM | BPF_W, dst, 0, off, imm)
    }

    pub const fn call_helper(func: i32) -> Self {
        Self::new(BPF_JMP | BPF_CALL, 0, 0, 0, func)
    }

    pub const fn exit() -> Self {
        Self::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0)
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BpfMapCreateAttr {
    pub map_type: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub map_flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BpfMapElemAttr {
    pub map_fd: u32,
    pub _pad: u32,
    pub key: u64,
    pub value: u64,
    pub flags: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BpfProgLoadAttr {
    pub prog_type: u32,
    pub insn_cnt: u32,
    pub insns: u64,
    pub license: u64,
    pub log_level: u32,
    pub log_size: u32,
    pub log_buf: u64,
    pub kern_version: u32,
    pub prog_flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BpfLinkCreateAttr {
    pub prog_fd: u32,
    pub target_ifindex: u32,
    pub attach_type: u32,
    pub flags: u32,
}

/// Linux `union bpf_attr` representation, 152 bytes.
#[repr(C)]
pub union BpfAttr {
    pub map_create: BpfMapCreateAttr,
    pub map_elem: BpfMapElemAttr,
    pub prog_load: BpfProgLoadAttr,
    pub link_create: BpfLinkCreateAttr,
    pub pad: [u8; 152],
}

/// Raw syscall wrapper for Linux `bpf(2)`.
///
/// # Safety
///
/// Caller must ensure `attr` points to an initialized memory buffer of at least `size`
/// bytes matching the kernel's ABI for command `cmd`, or NULL if the command expects no attributes.
pub unsafe fn sys_bpf(cmd: libc::c_int, attr: *const libc::c_void, size: usize) -> libc::c_long {
    // SAFETY: Invokes the Linux bpf syscall with caller-verified arguments.
    libc::syscall(libc::SYS_bpf, cmd, attr, size)
}

/// Creates a `BPF_MAP_TYPE_XSKMAP` map holding up to `max_entries` AF_XDP socket descriptors.
pub fn bpf_map_create_xsk(max_entries: u32) -> io::Result<RawFd> {
    let mut attr = BpfAttr { pad: [0u8; 152] };
    attr.map_create = BpfMapCreateAttr {
        map_type: BPF_MAP_TYPE_XSKMAP,
        key_size: 4,
        value_size: 4,
        max_entries,
        map_flags: 0,
    };

    // SAFETY: sys_bpf is called with BPF_MAP_CREATE, a valid pointer to stack-local
    // BpfAttr, and exact size of BpfAttr matching the kernel ABI.
    let res = unsafe {
        sys_bpf(
            BPF_MAP_CREATE,
            std::ptr::addr_of!(attr).cast::<libc::c_void>(),
            std::mem::size_of::<BpfAttr>(),
        )
    };

    if res < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(res as RawFd)
}

/// Updates an entry in an XSK map mapping `queue_id` to `xsk_fd`.
pub fn bpf_map_update_xsk(map_fd: RawFd, queue_id: u32, xsk_fd: RawFd) -> io::Result<()> {
    let mut attr = BpfAttr { pad: [0u8; 152] };
    let key = queue_id;
    let value = xsk_fd as u32;

    attr.map_elem = BpfMapElemAttr {
        map_fd: map_fd as u32,
        _pad: 0,
        key: std::ptr::addr_of!(key) as u64,
        value: std::ptr::addr_of!(value) as u64,
        flags: 0,
    };

    // SAFETY: sys_bpf is called with BPF_MAP_UPDATE_ELEM, attr points to valid
    // initialized BpfMapElemAttr, key and value point to valid stack locals that
    // outlive the syscall, and size matches sizeof(BpfAttr).
    let res = unsafe {
        sys_bpf(
            BPF_MAP_UPDATE_ELEM,
            std::ptr::addr_of!(attr).cast::<libc::c_void>(),
            std::mem::size_of::<BpfAttr>(),
        )
    };

    if res < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Create a BPF map of `map_type` (`BPF_MAP_TYPE_HASH`, `BPF_MAP_TYPE_ARRAY`, ...).
pub fn bpf_map_create(
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
) -> io::Result<RawFd> {
    let mut attr = BpfAttr { pad: [0u8; 152] };
    attr.map_create = BpfMapCreateAttr {
        map_type,
        key_size,
        value_size,
        max_entries,
        map_flags: 0,
    };
    // SAFETY: BPF_MAP_CREATE with a pointer to a stack-local, fully initialised
    // BpfAttr of the size passed.
    let res = unsafe {
        sys_bpf(
            BPF_MAP_CREATE,
            std::ptr::addr_of!(attr).cast::<libc::c_void>(),
            std::mem::size_of::<BpfAttr>(),
        )
    };
    if res < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(res as RawFd)
}

fn map_elem_op(
    cmd: libc::c_int,
    map_fd: RawFd,
    key: &[u8],
    value: Option<&[u8]>,
) -> io::Result<()> {
    let mut attr = BpfAttr { pad: [0u8; 152] };
    attr.map_elem = BpfMapElemAttr {
        map_fd: map_fd as u32,
        _pad: 0,
        key: key.as_ptr() as u64,
        value: value.map_or(0, |v| v.as_ptr() as u64),
        flags: 0,
    };
    // SAFETY: `attr` is a stack-local BpfAttr of the size passed; `key` and
    // `value` are live slices that outlive the call. The kernel reads exactly
    // the map's key and value sizes from them, which callers match (an
    // undersized slice is refused before the call).
    let res = unsafe {
        sys_bpf(
            cmd,
            std::ptr::addr_of!(attr).cast::<libc::c_void>(),
            std::mem::size_of::<BpfAttr>(),
        )
    };
    if res < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Insert or replace `key` -> `value` in `map_fd`. `key` and `value` must be
/// exactly the map's key and value sizes.
pub fn bpf_map_update(map_fd: RawFd, key: &[u8], value: &[u8]) -> io::Result<()> {
    map_elem_op(BPF_MAP_UPDATE_ELEM, map_fd, key, Some(value))
}

/// Remove `key` from `map_fd` (`Ok` when it was not there).
pub fn bpf_map_delete(map_fd: RawFd, key: &[u8]) -> io::Result<()> {
    match map_elem_op(BPF_MAP_DELETE_ELEM, map_fd, key, None) {
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(()),
        r => r,
    }
}

/// The maps and limits of the filtering redirect program
/// ([`bpf_prog_assemble_xdp_filtered`], #531).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XdpFilterSpec {
    /// UDP port the daemon listens on.
    pub listen_port: u16,
    /// `BPF_MAP_TYPE_XSKMAP`, keyed by RX queue.
    pub xsk_map_fd: RawFd,
    /// `BPF_MAP_TYPE_ARRAY` of one 8-byte entry (key 0): the interface's MAC in
    /// its first 6 bytes. Frames to any other destination MAC are passed.
    pub mac_map_fd: RawFd,
    /// `BPF_MAP_TYPE_HASH` with 4-byte keys: the IPv4 destinations to take
    /// (the listen address, or every local address for a wildcard listen).
    /// `None`: pass every IPv4 frame.
    pub local_v4_fd: Option<RawFd>,
    /// As `local_v4_fd`, with 16-byte IPv6 keys.
    pub local_v6_fd: Option<RawFd>,
    /// Longest frame to redirect (see [`bpf_prog_assemble_xdp_max_len`]).
    pub max_frame: u32,
}

fn ld_map_fd(code: &mut Vec<(BpfInsn, Option<u8>)>, reg: u8, fd: RawFd) {
    code.push((
        BpfInsn::new(BPF_LD | BPF_DW | BPF_IMM, reg, BPF_PSEUDO_MAP_FD, 0, fd),
        None,
    ));
    code.push((BpfInsn::new(0, 0, 0, 0, 0), None));
}

/// The redirect program the AF_XDP data path attaches (#531). It takes a
/// frame only when all of these hold, and passes everything else to the
/// kernel stack (`XDP_PASS`), where the daemon's kernel UDP socket, the
/// forwarding path or another listener gets it:
/// - no longer than `max_frame`, not an IPv4 fragment;
/// - UDP to `listen_port` (IPv6: no extension headers);
/// - the destination IP is in the family's local-address map (a family with
///   no map is never taken: a v4-only listener does not take IPv6);
/// - the destination MAC is the interface's (from the MAC map).
///
/// Comparisons are register to register on zero-extended loads, so no
/// immediate is sign-extended. Map lookups use the packet bytes as the key,
/// after the bounds check that covers them; r7 (data) and r8 (data end)
/// survive the helper calls.
pub fn bpf_prog_assemble_xdp_filtered(spec: &XdpFilterSpec) -> Vec<BpfInsn> {
    const IPV4: u8 = 0;
    const CHECK_MAC: u8 = 1;
    const PASS: u8 = 2;
    let eth_p_ip = (0x0800u16).to_be() as i32;
    let eth_p_ipv6 = (0x86ddu16).to_be() as i32;
    let udp_port = spec.listen_port.to_be() as i32;
    let frag_mask = (0x3fffu16).to_be() as i32;
    let max_frame = i32::try_from(spec.max_frame).unwrap_or(i32::MAX);

    let mut code: Vec<(BpfInsn, Option<u8>)> = Vec::with_capacity(96);
    let mut labels: Vec<(u8, usize)> = Vec::with_capacity(3);
    let op = |c: &mut Vec<(BpfInsn, Option<u8>)>, i: BpfInsn| c.push((i, None));
    let jmp = |c: &mut Vec<(BpfInsn, Option<u8>)>, i: BpfInsn, l: u8| c.push((i, Some(l)));

    // r6 = ctx; r7 = data; r8 = data_end
    op(&mut code, BpfInsn::mov64_reg(R6, R1));
    op(&mut code, BpfInsn::ldx_mem_w(R7, R6, 0));
    op(&mut code, BpfInsn::ldx_mem_w(R8, R6, 4));
    op(&mut code, BpfInsn::mov64_reg(R4, R7));
    op(&mut code, BpfInsn::add64_imm(R4, max_frame));
    jmp(&mut code, BpfInsn::jgt_reg(R8, R4, 0), PASS);
    op(&mut code, BpfInsn::mov64_reg(R4, R7));
    op(&mut code, BpfInsn::add64_imm(R4, 14));
    jmp(&mut code, BpfInsn::jgt_reg(R4, R8, 0), PASS);
    op(&mut code, BpfInsn::ldx_mem_h(R4, R7, 12));
    if spec.local_v4_fd.is_some() {
        jmp(&mut code, BpfInsn::jeq_imm(R4, eth_p_ip, 0), IPV4);
    }
    match spec.local_v6_fd {
        Some(v6) => {
            jmp(&mut code, BpfInsn::jne_imm(R4, eth_p_ipv6, 0), PASS);
            op(&mut code, BpfInsn::mov64_reg(R4, R7));
            op(&mut code, BpfInsn::add64_imm(R4, 62)); // 14 eth + 40 ip6 + 8 udp
            jmp(&mut code, BpfInsn::jgt_reg(R4, R8, 0), PASS);
            op(&mut code, BpfInsn::ldx_mem_b(R4, R7, 20)); // ip6->nexthdr
            jmp(&mut code, BpfInsn::jne_imm(R4, 17, 0), PASS);
            op(&mut code, BpfInsn::ldx_mem_h(R4, R7, 56)); // udp->dest
            jmp(&mut code, BpfInsn::jne_imm(R4, udp_port, 0), PASS);
            ld_map_fd(&mut code, R1, v6);
            op(&mut code, BpfInsn::mov64_reg(R2, R7));
            op(&mut code, BpfInsn::add64_imm(R2, 38)); // ip6->daddr
            op(&mut code, BpfInsn::call_helper(BPF_FUNC_MAP_LOOKUP_ELEM));
            jmp(&mut code, BpfInsn::jeq_imm(R0, 0, 0), PASS);
            jmp(&mut code, BpfInsn::ja(0), CHECK_MAC);
        }
        None => jmp(&mut code, BpfInsn::ja(0), PASS),
    }
    if let Some(v4) = spec.local_v4_fd {
        labels.push((IPV4, code.len()));
        op(&mut code, BpfInsn::mov64_reg(R4, R7));
        op(&mut code, BpfInsn::add64_imm(R4, 42)); // 14 eth + 20 ip + 8 udp
        jmp(&mut code, BpfInsn::jgt_reg(R4, R8, 0), PASS);
        op(&mut code, BpfInsn::ldx_mem_b(R4, R7, 23)); // ip->protocol
        jmp(&mut code, BpfInsn::jne_imm(R4, 17, 0), PASS);
        op(&mut code, BpfInsn::ldx_mem_h(R4, R7, 20)); // ip->frag_off
        op(&mut code, BpfInsn::and64_imm(R4, frag_mask));
        jmp(&mut code, BpfInsn::jne_imm(R4, 0, 0), PASS);
        op(&mut code, BpfInsn::ldx_mem_b(R5, R7, 14)); // ip->version_ihl
        op(&mut code, BpfInsn::and64_imm(R5, 0x0f));
        op(&mut code, BpfInsn::lsh64_imm(R5, 2));
        op(&mut code, BpfInsn::mov64_reg(R4, R7));
        op(&mut code, BpfInsn::add64_imm(R4, 14));
        op(&mut code, BpfInsn::add64_reg(R4, R5)); // r4 = UDP header
        op(&mut code, BpfInsn::mov64_reg(R5, R4));
        op(&mut code, BpfInsn::add64_imm(R5, 8));
        jmp(&mut code, BpfInsn::jgt_reg(R5, R8, 0), PASS);
        op(&mut code, BpfInsn::ldx_mem_h(R4, R4, 2)); // udp->dest
        jmp(&mut code, BpfInsn::jne_imm(R4, udp_port, 0), PASS);
        ld_map_fd(&mut code, R1, v4);
        op(&mut code, BpfInsn::mov64_reg(R2, R7));
        op(&mut code, BpfInsn::add64_imm(R2, 30)); // ip->daddr
        op(&mut code, BpfInsn::call_helper(BPF_FUNC_MAP_LOOKUP_ELEM));
        jmp(&mut code, BpfInsn::jeq_imm(R0, 0, 0), PASS);
    }
    // Destination MAC == the interface's (MAC map, key 0).
    labels.push((CHECK_MAC, code.len()));
    op(&mut code, BpfInsn::st_mem_w(R10, -4, 0));
    ld_map_fd(&mut code, R1, spec.mac_map_fd);
    op(&mut code, BpfInsn::mov64_reg(R2, R10));
    op(&mut code, BpfInsn::add64_imm(R2, -4));
    op(&mut code, BpfInsn::call_helper(BPF_FUNC_MAP_LOOKUP_ELEM));
    jmp(&mut code, BpfInsn::jeq_imm(R0, 0, 0), PASS);
    for off in [0i16, 2, 4] {
        op(&mut code, BpfInsn::ldx_mem_h(R1, R0, off));
        op(&mut code, BpfInsn::ldx_mem_h(R2, R7, off));
        jmp(&mut code, BpfInsn::jne_reg(R1, R2, 0), PASS);
    }
    // bpf_redirect_map(xsk_map, ctx->rx_queue_index, XDP_PASS)
    ld_map_fd(&mut code, R1, spec.xsk_map_fd);
    op(&mut code, BpfInsn::ldx_mem_w(R2, R6, 16));
    op(&mut code, BpfInsn::mov64_imm(R3, XDP_PASS));
    op(&mut code, BpfInsn::call_helper(BPF_FUNC_REDIRECT_MAP));
    op(&mut code, BpfInsn::exit());
    labels.push((PASS, code.len()));
    op(&mut code, BpfInsn::mov64_imm(R0, XDP_PASS));
    op(&mut code, BpfInsn::exit());

    code.iter()
        .enumerate()
        .map(|(idx, (insn, target))| match target {
            None => *insn,
            Some(l) => {
                let at = labels
                    .iter()
                    .find(|(name, _)| name == l)
                    .map(|(_, at)| *at)
                    .expect("every jump names a defined label");
                // Programs here are under 100 instructions: offsets fit i16.
                let off = (at as i64 - idx as i64 - 1) as i16;
                BpfInsn { off, ..*insn }
            }
        })
        .collect()
}

/// Load [`bpf_prog_assemble_xdp_filtered`]'s program; on a verifier refusal
/// the error carries the tail of the verifier log.
pub fn bpf_prog_load_xdp_filtered(spec: &XdpFilterSpec) -> io::Result<RawFd> {
    load_with_log(&bpf_prog_assemble_xdp_filtered(spec))
}

/// The longest frame [`bpf_prog_assemble_xdp`] redirects: a 2048-byte UMEM
/// chunk less the 256 bytes of `XDP_PACKET_HEADROOM` copy mode reserves.
pub const XDP_REDIRECT_MAX_FRAME_DEFAULT: u32 = 2048 - 256;

/// Assembles the dual-stack outer UDP eBPF XDP filter bytecode.
///
/// Matches both IPv4 (`0x0800`) and IPv6 (`0x86dd`) outer UDP datagrams targeting `listen_port`,
/// steering matched packets to AF_XDP rings via
/// `bpf_redirect_map(xsk_map_fd, ctx->rx_queue_index, XDP_PASS)`: a queue with no socket in
/// the map passes the packet to the kernel stack instead of dropping it (#531).
pub fn bpf_prog_assemble_xdp(listen_port: u16, xsk_map_fd: RawFd) -> Vec<BpfInsn> {
    bpf_prog_assemble_xdp_max_len(listen_port, xsk_map_fd, XDP_REDIRECT_MAX_FRAME_DEFAULT)
}

/// [`bpf_prog_assemble_xdp`] with an explicit longest frame to redirect.
///
/// Also passed to the kernel stack, never redirected (#531):
/// - frames longer than `max_frame` (a GRO or GSO super-frame, which generic XDP can see on
///   veth, and which would not fit a UMEM chunk);
/// - IPv4 fragments (MF set or a non-zero offset): only the first carries the UDP header,
///   and reassembly is the kernel's job.
pub fn bpf_prog_assemble_xdp_max_len(
    listen_port: u16,
    xsk_map_fd: RawFd,
    max_frame: u32,
) -> Vec<BpfInsn> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Label {
        Ipv4,
        Redirect,
        Pass,
    }
    let eth_p_ip = (0x0800u16).to_be() as i32;
    let eth_p_ipv6 = (0x86ddu16).to_be() as i32;
    let udp_port = listen_port.to_be() as i32;
    // Fragment bits (MF and the 13-bit offset) as the 16-bit load sees them.
    let frag_mask = (0x3fffu16).to_be() as i32;
    let max_frame = i32::try_from(max_frame).unwrap_or(i32::MAX);

    let mut code: Vec<(BpfInsn, Option<Label>)> = Vec::with_capacity(64);
    let mut labels: Vec<(Label, usize)> = Vec::with_capacity(3);
    let op = |code: &mut Vec<(BpfInsn, Option<Label>)>, i: BpfInsn| code.push((i, None));
    let jmp = |code: &mut Vec<(BpfInsn, Option<Label>)>, i: BpfInsn, l: Label| {
        code.push((i, Some(l)));
    };

    // r6 = ctx; r2 = data; r3 = data_end
    op(&mut code, BpfInsn::mov64_reg(R6, R1));
    op(&mut code, BpfInsn::ldx_mem_w(R2, R6, 0));
    op(&mut code, BpfInsn::ldx_mem_w(R3, R6, 4));
    // Longer than a UMEM chunk can hold: let the kernel have it.
    op(&mut code, BpfInsn::mov64_reg(R4, R2));
    op(&mut code, BpfInsn::add64_imm(R4, max_frame));
    jmp(&mut code, BpfInsn::jgt_reg(R3, R4, 0), Label::Pass);
    // Ethernet header in bounds; branch on the ethertype.
    op(&mut code, BpfInsn::mov64_reg(R4, R2));
    op(&mut code, BpfInsn::add64_imm(R4, 14));
    jmp(&mut code, BpfInsn::jgt_reg(R4, R3, 0), Label::Pass);
    op(&mut code, BpfInsn::ldx_mem_h(R4, R2, 12));
    jmp(&mut code, BpfInsn::jeq_imm(R4, eth_p_ip, 0), Label::Ipv4);
    jmp(&mut code, BpfInsn::jne_imm(R4, eth_p_ipv6, 0), Label::Pass);
    // IPv6: fixed header, next header UDP (no extension headers), port.
    op(&mut code, BpfInsn::mov64_reg(R4, R2));
    op(&mut code, BpfInsn::add64_imm(R4, 62)); // 14 eth + 40 ip6 + 8 udp
    jmp(&mut code, BpfInsn::jgt_reg(R4, R3, 0), Label::Pass);
    op(&mut code, BpfInsn::ldx_mem_b(R4, R2, 20)); // ip6->nexthdr
    jmp(&mut code, BpfInsn::jne_imm(R4, 17, 0), Label::Pass);
    op(&mut code, BpfInsn::ldx_mem_h(R4, R2, 56)); // udp->dest
    jmp(&mut code, BpfInsn::jne_imm(R4, udp_port, 0), Label::Pass);
    jmp(&mut code, BpfInsn::ja(0), Label::Redirect);
    // IPv4: protocol UDP, not a fragment, header length from IHL, port.
    labels.push((Label::Ipv4, code.len()));
    op(&mut code, BpfInsn::mov64_reg(R4, R2));
    op(&mut code, BpfInsn::add64_imm(R4, 42)); // 14 eth + 20 ip + 8 udp
    jmp(&mut code, BpfInsn::jgt_reg(R4, R3, 0), Label::Pass);
    op(&mut code, BpfInsn::ldx_mem_b(R4, R2, 23)); // ip->protocol
    jmp(&mut code, BpfInsn::jne_imm(R4, 17, 0), Label::Pass);
    op(&mut code, BpfInsn::ldx_mem_h(R4, R2, 20)); // ip->frag_off
    op(&mut code, BpfInsn::and64_imm(R4, frag_mask));
    jmp(&mut code, BpfInsn::jne_imm(R4, 0, 0), Label::Pass);
    op(&mut code, BpfInsn::ldx_mem_b(R5, R2, 14)); // ip->version_ihl
    op(&mut code, BpfInsn::and64_imm(R5, 0x0f));
    op(&mut code, BpfInsn::lsh64_imm(R5, 2));
    op(&mut code, BpfInsn::mov64_reg(R4, R2));
    op(&mut code, BpfInsn::add64_imm(R4, 14));
    op(&mut code, BpfInsn::add64_reg(R4, R5)); // r4 = UDP header
    op(&mut code, BpfInsn::mov64_reg(R5, R4));
    op(&mut code, BpfInsn::add64_imm(R5, 8));
    jmp(&mut code, BpfInsn::jgt_reg(R5, R3, 0), Label::Pass);
    op(&mut code, BpfInsn::ldx_mem_h(R4, R4, 2)); // udp->dest
    jmp(&mut code, BpfInsn::jne_imm(R4, udp_port, 0), Label::Pass);
    // bpf_redirect_map(xsk_map, ctx->rx_queue_index, XDP_PASS)
    labels.push((Label::Redirect, code.len()));
    op(
        &mut code,
        BpfInsn::new(
            BPF_LD | BPF_DW | BPF_IMM,
            R1,
            BPF_PSEUDO_MAP_FD,
            0,
            xsk_map_fd,
        ),
    );
    op(&mut code, BpfInsn::new(0, 0, 0, 0, 0));
    op(&mut code, BpfInsn::ldx_mem_w(R2, R6, 16));
    op(&mut code, BpfInsn::mov64_imm(R3, XDP_PASS));
    op(&mut code, BpfInsn::call_helper(BPF_FUNC_REDIRECT_MAP));
    op(&mut code, BpfInsn::exit());
    labels.push((Label::Pass, code.len()));
    op(&mut code, BpfInsn::mov64_imm(R0, XDP_PASS));
    op(&mut code, BpfInsn::exit());

    code.iter()
        .enumerate()
        .map(|(idx, (insn, target))| match target {
            None => *insn,
            Some(l) => {
                let at = labels
                    .iter()
                    .find(|(name, _)| name == l)
                    .map(|(_, at)| *at)
                    .expect("every jump names a defined label");
                // Programs here are ~50 instructions: offsets fit i16.
                let off = (at as i64 - idx as i64 - 1) as i16;
                BpfInsn { off, ..*insn }
            }
        })
        .collect()
}

/// Compiles and loads an eBPF XDP filter redirecting dual-stack UDP traffic for `listen_port` to `xsk_map_fd`.
pub fn bpf_prog_load_xdp(listen_port: u16, xsk_map_fd: RawFd) -> io::Result<RawFd> {
    bpf_prog_load_xdp_max_len(listen_port, xsk_map_fd, XDP_REDIRECT_MAX_FRAME_DEFAULT)
}

/// [`bpf_prog_load_xdp`] with an explicit longest frame to redirect. When the
/// verifier refuses the program, the load is retried with a log buffer so the
/// error says why.
pub fn bpf_prog_load_xdp_max_len(
    listen_port: u16,
    xsk_map_fd: RawFd,
    max_frame: u32,
) -> io::Result<RawFd> {
    load_with_log(&bpf_prog_assemble_xdp_max_len(
        listen_port,
        xsk_map_fd,
        max_frame,
    ))
}

/// Load `insns` as an XDP program; when the verifier refuses it, retry with a
/// log buffer so the error says why.
fn load_with_log(insns: &[BpfInsn]) -> io::Result<RawFd> {
    match prog_load(insns, None) {
        Ok(fd) => Ok(fd),
        Err(e) if matches!(e.raw_os_error(), Some(libc::EINVAL | libc::EACCES)) => {
            let mut log = vec![0u8; 64 * 1024];
            match prog_load(insns, Some(&mut log)) {
                Ok(fd) => Ok(fd),
                Err(e2) => {
                    let end = log.iter().position(|&b| b == 0).unwrap_or(log.len());
                    let text = String::from_utf8_lossy(&log[..end]);
                    let tail: Vec<&str> = text.lines().rev().take(3).collect();
                    Err(io::Error::new(
                        e2.kind(),
                        format!(
                            "{e2}; verifier: {}",
                            tail.into_iter().rev().collect::<Vec<_>>().join(" | ")
                        ),
                    ))
                }
            }
        }
        Err(e) => Err(e),
    }
}

fn prog_load(insns: &[BpfInsn], log: Option<&mut Vec<u8>>) -> io::Result<RawFd> {
    let license = b"GPL\0";
    let (log_level, log_size, log_buf) = match log {
        Some(buf) => (1, buf.len() as u32, buf.as_mut_ptr() as u64),
        None => (0, 0, 0),
    };
    let mut attr = BpfAttr { pad: [0u8; 152] };
    attr.prog_load = BpfProgLoadAttr {
        prog_type: BPF_PROG_TYPE_XDP,
        insn_cnt: insns.len() as u32,
        insns: insns.as_ptr() as u64,
        license: license.as_ptr() as u64,
        log_level,
        log_size,
        log_buf,
        kern_version: 0,
        prog_flags: 0,
    };

    // SAFETY: sys_bpf is called with BPF_PROG_LOAD, attr points to valid stack-local
    // BpfProgLoadAttr, the insns, license and (optional) log buffers outlive the syscall and
    // are as long as the lengths given, and size matches sizeof(BpfAttr).
    let res = unsafe {
        sys_bpf(
            BPF_PROG_LOAD,
            std::ptr::addr_of!(attr).cast::<libc::c_void>(),
            std::mem::size_of::<BpfAttr>(),
        )
    };

    if res < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(res as RawFd)
}

/// Fallback netlink-based attachment for older Linux kernels.
/// Linux Netlink XDP flags for `IFLA_XDP_FLAGS` (#186).
pub const XDP_FLAGS_SKB_MODE: u32 = 1 << 1;
pub const XDP_FLAGS_DRV_MODE: u32 = 1 << 2;
pub const XDP_FLAGS_HW_MODE: u32 = 1 << 3;

/// Attach only when no program is attached yet (`XDP_FLAGS_UPDATE_IF_NOEXIST`):
/// never replace another program on the interface.
pub const XDP_FLAGS_UPDATE_IF_NOEXIST: u32 = 1 << 0;
/// Replace (or detach) only the program named by `IFLA_XDP_EXPECTED_FD`.
pub const XDP_FLAGS_REPLACE: u32 = 1 << 4;
const XDP_FLAGS_MODES: u32 = XDP_FLAGS_SKB_MODE | XDP_FLAGS_DRV_MODE | XDP_FLAGS_HW_MODE;

const IFLA_XDP: u16 = 43;
const IFLA_XDP_FD: u16 = 1;
const IFLA_XDP_FLAGS: u16 = 3;
const IFLA_XDP_EXPECTED_FD: u16 = 8;

/// The `RTM_SETLINK` request that sets `fd` as `ifindex`'s XDP program (`-1`
/// detaches), with `flags`, and `expected_fd` as `IFLA_XDP_EXPECTED_FD`.
pub fn build_xdp_setlink_request(
    ifindex: u32,
    fd: RawFd,
    flags: u32,
    expected_fd: Option<RawFd>,
) -> Vec<u8> {
    fn attr(b: &mut Vec<u8>, ty: u16, data: &[u8]) {
        b.extend_from_slice(&((4 + data.len()) as u16).to_ne_bytes());
        b.extend_from_slice(&ty.to_ne_bytes());
        b.extend_from_slice(data);
        while !b.len().is_multiple_of(4) {
            b.push(0);
        }
    }
    let mut nested = Vec::with_capacity(32);
    attr(&mut nested, IFLA_XDP_FD, &fd.to_ne_bytes());
    if flags != 0 {
        attr(&mut nested, IFLA_XDP_FLAGS, &flags.to_ne_bytes());
    }
    if let Some(e) = expected_fd {
        attr(&mut nested, IFLA_XDP_EXPECTED_FD, &e.to_ne_bytes());
    }
    let mut b = Vec::with_capacity(64);
    b.extend_from_slice(&0u32.to_ne_bytes()); // length, patched below
    b.extend_from_slice(&libc::RTM_SETLINK.to_ne_bytes());
    b.extend_from_slice(&((libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16).to_ne_bytes());
    b.extend_from_slice(&1u32.to_ne_bytes()); // seq
    b.extend_from_slice(&0u32.to_ne_bytes()); // port id
                                              // struct ifinfomsg: family, pad, type, index, flags, change
    b.push(libc::AF_UNSPEC as u8);
    b.push(0);
    b.extend_from_slice(&0u16.to_ne_bytes());
    b.extend_from_slice(&(ifindex as i32).to_ne_bytes());
    b.extend_from_slice(&0u32.to_ne_bytes());
    b.extend_from_slice(&0u32.to_ne_bytes());
    attr(&mut b, libc::NLA_F_NESTED as u16 | IFLA_XDP, &nested);
    let len = b.len() as u32;
    b[0..4].copy_from_slice(&len.to_ne_bytes());
    b
}

/// Send one `RTM_SETLINK` XDP request and wait for its ACK.
fn netlink_set_xdp(
    ifindex: u32,
    fd: RawFd,
    flags: u32,
    expected_fd: Option<RawFd>,
) -> io::Result<()> {
    // SAFETY: plain socket(2) for a NETLINK_ROUTE socket; the result is checked.
    let nl_sock = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if nl_sock < 0 {
        return Err(io::Error::last_os_error());
    }
    let _sock_guard = AutoCloseFd(nl_sock);
    let req = build_xdp_setlink_request(ifindex, fd, flags, expected_fd);
    // SAFETY: `req` is a live buffer of `req.len()` bytes; the socket is open.
    let sent = unsafe { libc::send(nl_sock, req.as_ptr().cast::<libc::c_void>(), req.len(), 0) };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buf = [0u8; 512];
    // SAFETY: receiving into a stack buffer of the length passed.
    let n = unsafe {
        libc::recv(
            nl_sock,
            buf.as_mut_ptr().cast::<libc::c_void>(),
            buf.len(),
            0,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let n = n as usize;
    // nlmsghdr (16 bytes), then for NLMSG_ERROR an i32 error code.
    if n >= 20 && u16::from_ne_bytes([buf[4], buf[5]]) == libc::NLMSG_ERROR as u16 {
        let code = i32::from_ne_bytes([buf[16], buf[17], buf[18], buf[19]]);
        if code != 0 {
            return Err(io::Error::from_raw_os_error(code.saturating_neg()));
        }
    }
    Ok(())
}

/// Attach `prog_fd` to `ifindex` over netlink, only if no XDP program is
/// attached there yet (`XDP_FLAGS_UPDATE_IF_NOEXIST`; `EBUSY` otherwise).
fn netlink_attach_xdp_with_flags(ifindex: u32, prog_fd: RawFd, flags: u32) -> io::Result<RawFd> {
    netlink_set_xdp(ifindex, prog_fd, flags | XDP_FLAGS_UPDATE_IF_NOEXIST, None)?;
    Ok(prog_fd)
}

/// Detach `prog_fd` from `ifindex`, attached over netlink in `flags`' mode,
/// only if it is still the attached program (`XDP_FLAGS_REPLACE` with
/// `IFLA_XDP_EXPECTED_FD`, Linux 5.7+): a program someone attached since is
/// left alone (`EEXIST`).
pub fn netlink_detach_xdp(ifindex: u32, prog_fd: RawFd, flags: u32) -> io::Result<()> {
    netlink_set_xdp(
        ifindex,
        -1,
        (flags & XDP_FLAGS_MODES) | XDP_FLAGS_REPLACE,
        Some(prog_fd),
    )
}

/// Attaches an XDP program to the network interface specified by `ifindex`.
///
/// Tries modern `BPF_LINK_CREATE` first, falling back to netlink `RTM_SETLINK` if unsupported.
pub fn bpf_attach_xdp(ifindex: u32, prog_fd: RawFd) -> io::Result<RawFd> {
    bpf_attach_xdp_with_flags(ifindex, prog_fd, 0)
}

/// Internal implementation of XDP program attachment with driver-to-generic fallback.
pub fn attach_xdp_with_fallback_impl<F>(
    ifindex: u32,
    prog_fd: RawFd,
    flags: u32,
    mut attach: F,
) -> io::Result<RawFd>
where
    F: FnMut(u32, RawFd, u32) -> io::Result<RawFd>,
{
    if flags != 0 {
        attach(ifindex, prog_fd, flags)
    } else {
        match attach(ifindex, prog_fd, XDP_FLAGS_DRV_MODE) {
            Ok(link_fd) => Ok(link_fd),
            Err(e) => {
                let is_unsupported = matches!(
                    e.raw_os_error(),
                    Some(libc::EOPNOTSUPP | libc::EINVAL | libc::ENOSYS | 524 /* ENOTSUPP */)
                );
                if is_unsupported {
                    attach(ifindex, prog_fd, XDP_FLAGS_SKB_MODE)
                } else {
                    Err(e)
                }
            }
        }
    }
}

/// Attaches an XDP program to `ifindex` with multi-tier fallback (driver -> generic SKB).
pub fn attach_xdp_with_fallback(ifindex: u32, prog_fd: RawFd, flags: u32) -> io::Result<RawFd> {
    attach_xdp_with_fallback_impl(ifindex, prog_fd, flags, bpf_attach_xdp_with_flags)
}

/// Attaches an XDP program to the network interface with explicit driver/offload flags (#186).
pub fn bpf_attach_xdp_with_flags(ifindex: u32, prog_fd: RawFd, flags: u32) -> io::Result<RawFd> {
    // 1. Try BPF_LINK_CREATE (Linux 5.7+)
    let mut attr = BpfAttr { pad: [0u8; 152] };
    attr.link_create = BpfLinkCreateAttr {
        prog_fd: prog_fd as u32,
        target_ifindex: ifindex,
        attach_type: BPF_XDP,
        flags,
    };

    // SAFETY: sys_bpf called with BPF_LINK_CREATE and valid initialized link_create attributes.
    let res = unsafe {
        sys_bpf(
            BPF_LINK_CREATE,
            std::ptr::addr_of!(attr).cast::<libc::c_void>(),
            std::mem::size_of::<BpfAttr>(),
        )
    };

    if res >= 0 {
        return Ok(res as RawFd);
    }

    let link_err = io::Error::last_os_error();
    match link_err.raw_os_error() {
        Some(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP) => {
            // Fallback to Netlink RTM_SETLINK
            netlink_attach_xdp_with_flags(ifindex, prog_fd, flags)
        }
        _ => Err(link_err),
    }
}

/// How an XDP program is attached, so dropping its [`XdpRedirectFilter`]
/// detaches it again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XdpAttachment {
    /// Not attached by this filter (or deliberately leaked by `into_raw`).
    None,
    /// A `BPF_LINK_CREATE` link; closing the fd detaches the program.
    Link(RawFd),
    /// Attached with netlink `RTM_SETLINK`; detached by setting fd -1 with the same flags.
    Netlink { ifindex: u32, flags: u32 },
}

fn is_mode_unsupported(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EOPNOTSUPP | libc::EINVAL | libc::ENOSYS | 524 /* ENOTSUPP */)
    )
}

/// Attach `prog_fd` to `ifindex` and say how, and in which mode.
///
/// `flags == 0` tries driver (native) mode, then generic (skb) mode. Returns
/// the attachment and the `XDP_FLAGS_*` mode that took.
pub fn attach_xdp_tracked(
    ifindex: u32,
    prog_fd: RawFd,
    flags: u32,
) -> io::Result<(XdpAttachment, u32)> {
    let attach = |f: u32| -> io::Result<XdpAttachment> {
        let fd = bpf_attach_xdp_with_flags(ifindex, prog_fd, f)?;
        // The netlink fallback hands back the program fd; a link is a new fd.
        Ok(if fd == prog_fd {
            XdpAttachment::Netlink { ifindex, flags: f }
        } else {
            XdpAttachment::Link(fd)
        })
    };
    if flags != 0 {
        return attach(flags).map(|a| (a, flags));
    }
    match attach(XDP_FLAGS_DRV_MODE) {
        Ok(a) => Ok((a, XDP_FLAGS_DRV_MODE)),
        Err(e) if is_mode_unsupported(&e) => {
            attach(XDP_FLAGS_SKB_MODE).map(|a| (a, XDP_FLAGS_SKB_MODE))
        }
        Err(e) => Err(e),
    }
}

/// `"native"`, `"generic"` or `"offload"` for an `XDP_FLAGS_*` mode.
pub fn xdp_mode_name(flags: u32) -> &'static str {
    if flags & XDP_FLAGS_HW_MODE != 0 {
        "offload"
    } else if flags & XDP_FLAGS_SKB_MODE != 0 {
        "generic"
    } else if flags & XDP_FLAGS_DRV_MODE != 0 {
        "native"
    } else {
        "auto"
    }
}

/// RAII helper ensuring raw file descriptors are closed if initialization fails early.
pub(crate) struct AutoCloseFd(pub RawFd);

impl AutoCloseFd {
    pub fn into_raw(mut self) -> RawFd {
        let fd = self.0;
        self.0 = -1;
        fd
    }
}

impl Drop for AutoCloseFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            // SAFETY: Closing open file descriptor exclusively owned by AutoCloseFd.
            unsafe {
                libc::close(self.0);
            }
        }
    }
}

/// RAII container for loaded eBPF redirect map and XDP program.
pub struct XdpRedirectFilter {
    map_fd: RawFd,
    prog_fd: RawFd,
    attachment: XdpAttachment,
    attached_flags: u32,
}

impl XdpRedirectFilter {
    /// Constructs a new `XdpRedirectFilter` from existing raw map and program file descriptors.
    pub fn new(map_fd: RawFd, prog_fd: RawFd) -> Self {
        Self {
            map_fd,
            prog_fd,
            attachment: XdpAttachment::None,
            attached_flags: 0,
        }
    }

    /// How the program is attached (detached again on drop).
    pub fn attachment(&self) -> XdpAttachment {
        self.attachment
    }

    /// The `XDP_FLAGS_*` mode the program was attached in (see [`xdp_mode_name`]).
    pub fn attached_flags(&self) -> u32 {
        self.attached_flags
    }

    /// Create the XSK map, load the redirect program for `listen_port` and attach it to
    /// `ifname`, reporting which step failed and why (#531).
    ///
    /// `queue_fds` must be bound AF_XDP sockets with stocked fill rings: the program starts
    /// redirecting as soon as it is attached. Packets on a queue with no socket in the map
    /// go to the kernel stack (`XDP_PASS`), as do frames longer than `max_frame`.
    pub fn try_attach(
        ifname: &str,
        listen_port: u16,
        queue_fds: &[(u32, RawFd)],
        flags: u32,
        max_frame: u32,
    ) -> io::Result<Self> {
        Self::attach_inner(ifname, queue_fds, flags, |map_fd| {
            bpf_prog_load_xdp_max_len(listen_port, map_fd, max_frame)
        })
    }

    /// [`Self::try_attach`] with the filtering program
    /// ([`bpf_prog_assemble_xdp_filtered`]): only frames to one of this host's
    /// addresses (`spec`'s maps) and the interface's MAC are redirected. The
    /// XSK map is created here; `spec.xsk_map_fd` is ignored.
    pub fn try_attach_filtered(
        ifname: &str,
        queue_fds: &[(u32, RawFd)],
        flags: u32,
        spec: XdpFilterSpec,
    ) -> io::Result<Self> {
        Self::attach_inner(ifname, queue_fds, flags, |map_fd| {
            bpf_prog_load_xdp_filtered(&XdpFilterSpec {
                xsk_map_fd: map_fd,
                ..spec
            })
        })
    }

    fn attach_inner(
        ifname: &str,
        queue_fds: &[(u32, RawFd)],
        flags: u32,
        load: impl FnOnce(RawFd) -> io::Result<RawFd>,
    ) -> io::Result<Self> {
        fn ctx(what: &str, e: io::Error) -> io::Error {
            io::Error::new(e.kind(), format!("{what}: {e}"))
        }
        let c_ifname = CString::new(ifname).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "interface name contains NUL")
        })?;
        // SAFETY: c_ifname is a valid null-terminated C string.
        let ifindex = unsafe { libc::if_nametoindex(c_ifname.as_ptr()) };
        if ifindex == 0 {
            return Err(ctx(
                &format!("interface {ifname:?}"),
                io::Error::last_os_error(),
            ));
        }
        let max_queue_id = queue_fds.iter().map(|(q, _)| *q).max().unwrap_or(0);
        let max_entries = max_queue_id.saturating_add(1).max(64);
        let map_fd = bpf_map_create_xsk(max_entries).map_err(|e| ctx("create XSK map", e))?;
        let map_guard = AutoCloseFd(map_fd);
        for &(queue_id, xsk_fd) in queue_fds {
            bpf_map_update_xsk(map_fd, queue_id, xsk_fd)
                .map_err(|e| ctx(&format!("add queue {queue_id} to XSK map"), e))?;
        }
        let prog_fd = load(map_fd).map_err(|e| ctx("load XDP program", e))?;
        let prog_guard = AutoCloseFd(prog_fd);
        let (attachment, attached_flags) = attach_xdp_tracked(ifindex, prog_fd, flags)
            .map_err(|e| ctx(&format!("attach XDP program to {ifname}"), e))?;
        Ok(Self {
            map_fd: map_guard.into_raw(),
            prog_fd: prog_guard.into_raw(),
            attachment,
            attached_flags,
        })
    }

    /// File descriptor of the underlying `BPF_MAP_TYPE_XSKMAP`.
    pub fn map_fd(&self) -> RawFd {
        self.map_fd
    }

    /// File descriptor of the loaded eBPF XDP redirect program.
    pub fn prog_fd(&self) -> RawFd {
        self.prog_fd
    }

    /// Consumes the filter container, returning raw file descriptors `(map_fd, prog_fd)`
    /// without closing them.
    ///
    /// The attachment is left in place (a `BPF_LINK_CREATE` link fd stays open for the life of
    /// the process), as before #531.
    pub fn into_raw(mut self) -> (RawFd, RawFd) {
        let map_fd = self.map_fd;
        let prog_fd = self.prog_fd;
        self.map_fd = -1;
        self.prog_fd = -1;
        self.attachment = XdpAttachment::None;
        (map_fd, prog_fd)
    }

    /// Dynamically sets or updates the AF_XDP socket file descriptor for a specific queue ID in the map.
    pub fn set_socket_for_queue(&mut self, queue_id: u32, xsk_fd: RawFd) -> io::Result<()> {
        if self.map_fd < 0 {
            return Err(io::Error::from_raw_os_error(libc::EBADF));
        }
        if xsk_fd < 0 {
            return Err(io::Error::from_raw_os_error(libc::EBADF));
        }
        bpf_map_update_xsk(self.map_fd, queue_id, xsk_fd)
    }

    /// Loads and attaches a multi-queue XDP redirect filter to `ifname` for `listen_port`
    /// across the specified `queue_fds` with default flags (opportunistic driver -> generic fallback).
    pub fn load_multi_queue(
        ifname: &str,
        listen_port: u16,
        queue_fds: &[(u32, RawFd)],
    ) -> Result<Self, BpfFilterStatus> {
        Self::load_multi_queue_with_flags(ifname, listen_port, queue_fds, 0)
    }

    /// Loads and attaches a multi-queue XDP redirect filter to `ifname` for `listen_port`
    /// across the specified `queue_fds` with explicit netlink/BPF flags.
    pub fn load_multi_queue_with_flags(
        ifname: &str,
        listen_port: u16,
        queue_fds: &[(u32, RawFd)],
        flags: u32,
    ) -> Result<Self, BpfFilterStatus> {
        if queue_fds.iter().any(|&(_, fd)| fd < 0) {
            return Err(BpfFilterStatus::Unsupported);
        }
        Self::try_attach(
            ifname,
            listen_port,
            queue_fds,
            flags,
            XDP_REDIRECT_MAX_FRAME_DEFAULT,
        )
        .map_err(|e| match e.raw_os_error() {
            Some(libc::EPERM | libc::EACCES) => BpfFilterStatus::FallbackUnprivileged,
            _ => BpfFilterStatus::Unsupported,
        })
    }

    /// Loads and attaches an XDP redirect filter to `ifname` for `listen_port` on a single queue.
    pub fn load_and_attach(
        ifname: &str,
        listen_port: u16,
        queue_id: u32,
        xsk_fd: RawFd,
    ) -> Result<Self, BpfFilterStatus> {
        Self::load_multi_queue(ifname, listen_port, &[(queue_id, xsk_fd)])
    }

    /// Loads and attaches an XDP redirect filter to `ifname` for `listen_port` on a single queue with flags.
    pub fn load_and_attach_with_flags(
        ifname: &str,
        listen_port: u16,
        queue_id: u32,
        xsk_fd: RawFd,
        flags: u32,
    ) -> Result<Self, BpfFilterStatus> {
        Self::load_multi_queue_with_flags(ifname, listen_port, &[(queue_id, xsk_fd)], flags)
    }

    /// Opportunistically attempts to attach the eBPF XDP redirect filter across multiple queues.
    ///
    /// Degrades fail-soft to `FallbackUnprivileged` or `Unsupported` without panicking.
    pub fn attach_multi_queue(
        ifname: &str,
        listen_port: u16,
        queue_fds: &[(u32, RawFd)],
    ) -> BpfFilterStatus {
        Self::attach_multi_queue_with_flags(ifname, listen_port, queue_fds, 0)
    }

    /// Opportunistically attempts to attach the eBPF XDP redirect filter across multiple queues with flags.
    pub fn attach_multi_queue_with_flags(
        ifname: &str,
        listen_port: u16,
        queue_fds: &[(u32, RawFd)],
        flags: u32,
    ) -> BpfFilterStatus {
        match Self::load_multi_queue_with_flags(ifname, listen_port, queue_fds, flags) {
            Ok(filter) => {
                let (map_fd, prog_fd) = filter.into_raw();
                if map_fd >= 0 {
                    // SAFETY: Closing unexported map descriptor; kernel keeps map reference alive via BPF prog.
                    unsafe {
                        libc::close(map_fd);
                    }
                }
                BpfFilterStatus::Attached(prog_fd)
            }
            Err(status) => status,
        }
    }

    /// Opportunistically attempts to attach the eBPF XDP redirect filter on a single queue.
    ///
    /// Degrades fail-soft to `FallbackUnprivileged` or `Unsupported` without panicking.
    pub fn attach_opportunistic(
        ifname: &str,
        listen_port: u16,
        queue_id: u32,
        xsk_fd: RawFd,
    ) -> BpfFilterStatus {
        Self::attach_multi_queue(ifname, listen_port, &[(queue_id, xsk_fd)])
    }

    /// Opportunistically attempts to attach the eBPF XDP redirect filter on a single queue with flags.
    pub fn attach_opportunistic_with_flags(
        ifname: &str,
        listen_port: u16,
        queue_id: u32,
        xsk_fd: RawFd,
        flags: u32,
    ) -> BpfFilterStatus {
        Self::attach_multi_queue_with_flags(ifname, listen_port, &[(queue_id, xsk_fd)], flags)
    }
}

impl Drop for XdpRedirectFilter {
    fn drop(&mut self) {
        match self.attachment {
            XdpAttachment::None => {}
            XdpAttachment::Link(fd) => {
                // SAFETY: the link fd came from BPF_LINK_CREATE and is owned by this filter;
                // closing it detaches the program.
                unsafe {
                    libc::close(fd);
                }
            }
            XdpAttachment::Netlink { ifindex, flags } => {
                // Best effort, and only our own program: a program attached
                // by someone else since is left in place.
                if self.prog_fd >= 0 {
                    let _ = netlink_detach_xdp(ifindex, self.prog_fd, flags);
                }
            }
        }
        self.attachment = XdpAttachment::None;
        if self.map_fd >= 0 {
            // SAFETY: self.map_fd is an open file descriptor owned by XdpRedirectFilter.
            // Closing it releases the kernel BPF map resource.
            unsafe {
                libc::close(self.map_fd);
            }
            self.map_fd = -1;
        }
        if self.prog_fd >= 0 {
            // SAFETY: self.prog_fd is an open file descriptor owned by XdpRedirectFilter.
            // Closing it releases userspace reference to the BPF program.
            unsafe {
                libc::close(self.prog_fd);
            }
            self.prog_fd = -1;
        }
    }
}
