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
pub const BPF_OBJ_GET_INFO_BY_FD: libc::c_int = 15;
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
/// `bpf_xdp_get_buff_len(ctx)`: the whole frame's length, every fragment of
/// a multi-buffer frame included (Linux 5.18+).
pub const BPF_FUNC_XDP_GET_BUFF_LEN: i32 = 188;

/// `BPF_PROG_LOAD` flag (Linux 5.18+): the XDP program handles multi-buffer
/// frames, so a driver may hand it frames over several buffers (jumbo MTU).
/// Without it, native XDP refuses to attach to a veth or ENA link whose MTU
/// does not fit one page (#542).
pub const BPF_F_XDP_HAS_FRAGS: u32 = 1 << 5;

// XDP return actions
pub const XDP_PASS: i32 = 2;
/// XDP action: drop the frame.
pub const XDP_DROP: i32 = 1;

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

    /// `if dst > imm goto off` (unsigned; `imm` must be non-negative, as it
    /// is sign-extended).
    pub const fn jgt_imm(dst: u8, imm: i32, off: i16) -> Self {
        // BPF_JMP | BPF_JGT | BPF_K. The bits are disjoint, so `+` is `|`
        // (written as `+` because `|` and `^` would be indistinguishable to
        // mutation testing, as in `jne_reg`), and BPF_K is 0, so it is left
        // out (adding or subtracting it would be the same).
        Self::new(BPF_JMP + BPF_JGT, dst, 0, off, imm)
    }

    pub const fn jne_imm(dst: u8, imm: i32, off: i16) -> Self {
        Self::new(BPF_JMP | BPF_JNE | BPF_K, dst, 0, off, imm)
    }

    // The opcode fields below (class, operation, source or size) occupy
    // disjoint bits, so `+` composes them exactly as `|` would. A field
    // that is 0 comes first, as the left operand.

    /// `if dst != src goto +off` (64-bit registers).
    pub const fn jne_reg(dst: u8, src: u8, off: i16) -> Self {
        Self::new(BPF_JMP + BPF_JNE + BPF_X, dst, src, off, 0)
    }

    /// `*(u32 *)(dst + off) = imm`.
    pub const fn st_mem_w(dst: u8, off: i16, imm: i32) -> Self {
        Self::new(BPF_W + BPF_ST + BPF_MEM, dst, 0, off, imm)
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

/// `bpf_attr.info` for `BPF_OBJ_GET_INFO_BY_FD`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct BpfObjInfoAttr {
    pub bpf_fd: u32,
    pub info_len: u32,
    pub info: u64,
}

/// Linux `union bpf_attr` representation, 152 bytes.
#[repr(C)]
pub union BpfAttr {
    pub map_create: BpfMapCreateAttr,
    pub map_elem: BpfMapElemAttr,
    pub prog_load: BpfProgLoadAttr,
    pub link_create: BpfLinkCreateAttr,
    pub obj_info: BpfObjInfoAttr,
    pub pad: [u8; 152],
}

/// Whether a netlink detach (`XDP_FLAGS_REPLACE` naming our program)
/// failed because our program is not attached any more: `ENODEV`, the
/// interface is gone; `EEXIST`, another program (or none) is attached.
fn detach_found_it_gone(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::ENODEV | libc::EEXIST))
}

/// A program id read by [`bpf_prog_id`], if it names a program: the
/// kernel never hands out id 0.
fn known_prog_id(read: io::Result<u32>) -> Option<u32> {
    read.ok().filter(|&id| id != 0)
}

/// The kernel's id of the BPF program `prog_fd` (`bpf_prog_info.id`, what
/// `bpftool prog` and `ip link` show), from `BPF_OBJ_GET_INFO_BY_FD`.
pub fn bpf_prog_id(prog_fd: RawFd) -> io::Result<u32> {
    let fd = u32::try_from(prog_fd).map_err(|_| io::Error::from_raw_os_error(libc::EBADF))?;
    // The head of `struct bpf_prog_info`: `type`, then `id`. The kernel
    // copies at most `info_len` bytes, so asking for these two is enough.
    let mut info = [0u32; 2];
    let mut attr = BpfAttr { pad: [0u8; 152] };
    attr.obj_info = BpfObjInfoAttr {
        bpf_fd: fd,
        info_len: std::mem::size_of_val(&info) as u32,
        info: info.as_mut_ptr() as u64,
    };
    // SAFETY: `attr` is a zeroed `bpf_attr` with the `info` member set; it
    // points at `info`, a live buffer of `info_len` bytes the kernel writes.
    // The kernel also writes `info_len` back into `attr` (the length it
    // filled), so it gets a mutable pointer to the live, exclusively
    // borrowed `attr`.
    let rc = unsafe {
        sys_bpf(
            BPF_OBJ_GET_INFO_BY_FD,
            std::ptr::addr_of_mut!(attr).cast::<libc::c_void>(),
            std::mem::size_of::<BpfAttr>(),
        )
    };
    cvt(rc)?;
    Ok(info[1])
}

/// Raw syscall wrapper for Linux `bpf(2)`.
///
/// # Safety
///
/// Caller must ensure `attr` points to an initialized memory buffer of at least `size`
/// bytes matching the kernel's ABI for command `cmd`, or NULL if the command expects no attributes.
pub unsafe fn sys_bpf(cmd: libc::c_int, attr: *const libc::c_void, size: usize) -> libc::c_long {
    // SAFETY: Invokes the Linux bpf syscall with caller-verified arguments.
    unsafe { libc::syscall(libc::SYS_bpf, cmd, attr, size) }
}

/// A syscall's return value as a `Result`: negative is failure, with the
/// error in `errno` (std's `cvt`).
fn cvt(ret: libc::c_long) -> io::Result<libc::c_long> {
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(ret)
    }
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
    cvt(res).map(|fd| fd as RawFd)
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
    cvt(res).map(drop)
}

/// Insert or replace `key` -> `value` in `map_fd`. `key` and `value` must be
/// exactly the map's key and value sizes.
pub fn bpf_map_update(map_fd: RawFd, key: &[u8], value: &[u8]) -> io::Result<()> {
    map_elem_op(BPF_MAP_UPDATE_ELEM, map_fd, key, Some(value))
}

/// Remove `key` from `map_fd` (`Ok` when it was not there).
pub fn bpf_map_delete(map_fd: RawFd, key: &[u8]) -> io::Result<()> {
    ok_if_absent(map_elem_op(BPF_MAP_DELETE_ELEM, map_fd, key, None))
}

/// A delete's result, with "no such key" (`ENOENT`) counted as done.
fn ok_if_absent(r: io::Result<()>) -> io::Result<()> {
    match r {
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
    /// Assemble the multi-buffer-aware program: the length check uses
    /// `bpf_xdp_get_buff_len`, which counts every fragment, and it is loaded
    /// with `BPF_F_XDP_HAS_FRAGS` (#542). The headers are still read from the
    /// first buffer; a frame whose first buffer is shorter than its headers
    /// is passed to the kernel.
    pub frags: bool,
    /// The sockets were bound without `XDP_USE_SG`: the multi-buffer-aware
    /// program also passes a frame whose whole length is longer than its
    /// first buffer (a fragmented buffer), as such a socket takes none and
    /// kernels up to 6.5 refuse to redirect one to it at all. No effect on
    /// the single-buffer program, which sees only linear frames.
    pub linear_only: bool,
}

impl XdpFilterSpec {
    /// This spec with `xsk_map_fd` replaced.
    fn with_xsk_map(self, xsk_map_fd: RawFd) -> Self {
        Self { xsk_map_fd, ..self }
    }

    /// This spec for the program of one attach mode: with the XSK map, and
    /// multi-buffer-aware only if it asks for that and the mode wants it
    /// (`frags`: native mode, see [`attach_for_mode`]).
    fn for_mode(self, xsk_map_fd: RawFd, frags: bool) -> Self {
        Self {
            frags: self.frags && frags,
            ..self.with_xsk_map(xsk_map_fd)
        }
    }
}

fn ld_map_fd(code: &mut Vec<(BpfInsn, Option<u8>)>, reg: u8, fd: RawFd) {
    code.push((
        // BPF_LD | BPF_DW | BPF_IMM: disjoint bits, the zero fields (BPF_LD,
        // BPF_IMM) as left operands.
        BpfInsn::new(BPF_LD + (BPF_IMM + BPF_DW), reg, BPF_PSEUDO_MAP_FD, 0, fd),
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
/// - the source is not a martian: IPv4 `0.0.0.0/8`, loopback or one of the
///   addresses in that map is passed to the kernel, whose martian filter
///   drops and counts it; IPv4 `224.0.0.0` and up, IPv6 multicast, `::/80`
///   or an address in the IPv6 map is dropped (`XDP_DROP`), as the kernel
///   would accept some of those (the shard checks again, and also refuses
///   link-local sources sent to a non-link-local address);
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
    const V6_OWN: u8 = 3;
    const DROP: u8 = 4;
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
    if spec.frags {
        // The whole frame, all fragments: longer than `max_frame` passes.
        op(&mut code, BpfInsn::call_helper(BPF_FUNC_XDP_GET_BUFF_LEN));
        op(&mut code, BpfInsn::mov64_imm(R4, max_frame));
        jmp(&mut code, BpfInsn::jgt_reg(R0, R4, 0), PASS);
    }
    op(&mut code, BpfInsn::ldx_mem_w(R7, R6, 0));
    op(&mut code, BpfInsn::ldx_mem_w(R8, R6, 4));
    if spec.frags && spec.linear_only {
        // r0 (the whole length, at most `max_frame` here) beyond the first
        // buffer: fragmented, so it goes to the kernel stack.
        op(&mut code, BpfInsn::mov64_reg(R4, R7));
        op(&mut code, BpfInsn::add64_reg(R4, R0));
        jmp(&mut code, BpfInsn::jgt_reg(R4, R8, 0), PASS);
    }
    if !spec.frags {
        op(&mut code, BpfInsn::mov64_reg(R4, R7));
        op(&mut code, BpfInsn::add64_imm(R4, max_frame));
        jmp(&mut code, BpfInsn::jgt_reg(R8, R4, 0), PASS);
    }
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
            // Martian sources are dropped here: the IPv6 stack would accept
            // some of them (an own address, parts of ::/80), and a frame
            // passed to it would reach the kernel socket unchecked.
            // Multicast (ff00::/8), and ::/80 (unspecified, loopback,
            // IPv4-compatible and IPv4-mapped; the rest of it is reserved).
            op(&mut code, BpfInsn::ldx_mem_b(R4, R7, 22)); // ip6->saddr[0]
            jmp(&mut code, BpfInsn::jeq_imm(R4, 0xff, 0), DROP);
            op(&mut code, BpfInsn::ldx_mem_w(R4, R7, 22));
            jmp(&mut code, BpfInsn::jne_imm(R4, 0, 0), V6_OWN);
            op(&mut code, BpfInsn::ldx_mem_w(R4, R7, 26));
            jmp(&mut code, BpfInsn::jne_imm(R4, 0, 0), V6_OWN);
            op(&mut code, BpfInsn::ldx_mem_h(R4, R7, 30));
            jmp(&mut code, BpfInsn::jeq_imm(R4, 0, 0), DROP);
            // From one of this host's own addresses.
            labels.push((V6_OWN, code.len()));
            ld_map_fd(&mut code, R1, v6);
            op(&mut code, BpfInsn::mov64_reg(R2, R7));
            op(&mut code, BpfInsn::add64_imm(R2, 22)); // ip6->saddr
            op(&mut code, BpfInsn::call_helper(BPF_FUNC_MAP_LOOKUP_ELEM));
            jmp(&mut code, BpfInsn::jne_imm(R0, 0, 0), DROP);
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
        // Martian sources. 0.0.0.0/8 and loopback go to the kernel, whose
        // martian filter drops and counts them (`in_martian_src`); so does
        // a source that is one of this host's addresses (below). 224.0.0.0
        // and up (multicast, class E, the limited broadcast) is dropped
        // here: the kernel accepts class E sources.
        op(&mut code, BpfInsn::ldx_mem_b(R4, R7, 26)); // ip->saddr[0]
        jmp(&mut code, BpfInsn::jeq_imm(R4, 0, 0), PASS);
        jmp(&mut code, BpfInsn::jeq_imm(R4, 127, 0), PASS);
        jmp(&mut code, BpfInsn::jgt_imm(R4, 223, 0), DROP);
        // From one of this host's own addresses: the kernel drops it.
        ld_map_fd(&mut code, R1, v4);
        op(&mut code, BpfInsn::mov64_reg(R2, R7));
        op(&mut code, BpfInsn::add64_imm(R2, 26)); // ip->saddr
        op(&mut code, BpfInsn::call_helper(BPF_FUNC_MAP_LOOKUP_ELEM));
        jmp(&mut code, BpfInsn::jne_imm(R0, 0, 0), PASS);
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
    labels.push((DROP, code.len()));
    op(&mut code, BpfInsn::mov64_imm(R0, XDP_DROP));
    op(&mut code, BpfInsn::exit());

    code.iter()
        .enumerate()
        .map(|(idx, (insn, target))| match target {
            None => *insn,
            Some(l) => {
                #[expect(
                    clippy::expect_used,
                    reason = "static BPF program only jumps to labels defined in this function"
                )]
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
/// the error carries the tail of the verifier log. With `spec.frags`, it is
/// loaded with `BPF_F_XDP_HAS_FRAGS`; a kernel that refuses that (before
/// Linux 5.18) gets the single-buffer program instead. Returns the program
/// and whether it is the multi-buffer one.
pub fn bpf_prog_load_xdp_filtered(spec: &XdpFilterSpec) -> io::Result<(RawFd, bool)> {
    load_filtered_using(spec, prog_load).map(|(fd, frags, _)| (fd, frags))
}

/// A loaded redirect program: its fd, whether it is the multi-buffer-aware
/// one, and why that one was refused when it was asked for.
type Loaded = (RawFd, bool, Option<String>);

/// [`bpf_prog_load_xdp_filtered`] with the loader passed in.
fn load_filtered_using(
    spec: &XdpFilterSpec,
    mut load: impl FnMut(&[BpfInsn], u32, Option<&mut Vec<u8>>) -> io::Result<RawFd>,
) -> io::Result<Loaded> {
    let mut refused = None;
    if spec.frags {
        let insns = bpf_prog_assemble_xdp_filtered(spec);
        match load(&insns, BPF_F_XDP_HAS_FRAGS, None) {
            Ok(fd) => return Ok((fd, true, None)),
            Err(e) => refused = Some(e.to_string()),
        }
    }
    let single = XdpFilterSpec {
        frags: false,
        ..*spec
    };
    let insns = bpf_prog_assemble_xdp_filtered(&single);
    load_with_log_using(&insns, |i, log| load(i, 0, log)).map(|fd| (fd, false, refused))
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
                #[expect(
                    clippy::expect_used,
                    reason = "static BPF program only jumps to labels defined in this function"
                )]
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
    load_with_log_using(insns, |i, log| prog_load(i, 0, log))
}

/// [`load_with_log`] with the loader (`prog_load`) passed in.
fn load_with_log_using(
    insns: &[BpfInsn],
    mut load: impl FnMut(&[BpfInsn], Option<&mut Vec<u8>>) -> io::Result<RawFd>,
) -> io::Result<RawFd> {
    match load(insns, None) {
        Ok(fd) => Ok(fd),
        Err(e) if matches!(e.raw_os_error(), Some(libc::EINVAL | libc::EACCES)) => {
            let mut log = vec![0u8; 64 * 1024];
            match load(insns, Some(&mut log)) {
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

fn prog_load(insns: &[BpfInsn], prog_flags: u32, log: Option<&mut Vec<u8>>) -> io::Result<RawFd> {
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
        prog_flags,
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
    cvt(res).map(|fd| fd as RawFd)
}

/// Fallback netlink-based attachment for older Linux kernels.
/// Linux Netlink XDP flags for `IFLA_XDP_FLAGS` (#186).
pub const XDP_FLAGS_SKB_MODE: u32 = 1 << 1;
pub const XDP_FLAGS_DRV_MODE: u32 = 1 << 2;
pub const XDP_FLAGS_HW_MODE: u32 = 1 << 3;

/// Attach only when no program is attached yet (`XDP_FLAGS_UPDATE_IF_NOEXIST`):
/// never replace another program on the interface.
pub const XDP_FLAGS_UPDATE_IF_NOEXIST: u32 = 1;
/// Replace (or detach) only the program named by `IFLA_XDP_EXPECTED_FD`.
pub const XDP_FLAGS_REPLACE: u32 = 1 << 4;
// Disjoint bits: `+` is `|` here.
const XDP_FLAGS_MODES: u32 = XDP_FLAGS_SKB_MODE + XDP_FLAGS_DRV_MODE + XDP_FLAGS_HW_MODE;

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
    // Disjoint flag bits: `+` is `|` here.
    b.extend_from_slice(&((libc::NLM_F_REQUEST + libc::NLM_F_ACK) as u16).to_ne_bytes());
    b.extend_from_slice(&1u32.to_ne_bytes()); // seq
    b.extend_from_slice(&0u32.to_ne_bytes()); // port id
                                              // struct ifinfomsg: family, pad, type, index, flags, change
    b.push(libc::AF_UNSPEC as u8);
    b.push(0);
    b.extend_from_slice(&0u16.to_ne_bytes());
    b.extend_from_slice(&(ifindex as i32).to_ne_bytes());
    b.extend_from_slice(&0u32.to_ne_bytes());
    b.extend_from_slice(&0u32.to_ne_bytes());
    attr(&mut b, libc::NLA_F_NESTED as u16 + IFLA_XDP, &nested);
    let len = b.len() as u32;
    b[0..4].copy_from_slice(&len.to_ne_bytes());
    b
}

/// Send one `RTM_SETLINK` XDP request (see [`build_xdp_setlink_request`])
/// and wait for its ACK.
fn netlink_send_xdp(req: &[u8]) -> io::Result<()> {
    // SAFETY: plain socket(2) for a NETLINK_ROUTE socket; the result is checked.
    let nl_sock = cvt(libc::c_long::from(unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    }))? as RawFd;
    let _sock_guard = AutoCloseFd(nl_sock);
    // The kernel answers a well-formed request at once; a malformed one gets
    // no answer, so bound the wait for it.
    let timeout = libc::timeval {
        tv_sec: 5,
        tv_usec: 0,
    };
    // SAFETY: `timeout` is a live `timeval` of the size passed; the socket is open.
    cvt(libc::c_long::from(unsafe {
        libc::setsockopt(
            nl_sock,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            std::ptr::addr_of!(timeout).cast::<libc::c_void>(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        )
    }))?;
    // SAFETY: `req` is a live buffer of `req.len()` bytes; the socket is open.
    let sent = unsafe { libc::send(nl_sock, req.as_ptr().cast::<libc::c_void>(), req.len(), 0) };
    cvt(sent as libc::c_long)?;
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
    let n = cvt(n as libc::c_long)? as usize;
    netlink_ack_result(&buf[..n])
}

/// The outcome a netlink reply reports: an `NLMSG_ERROR` with a non-zero
/// code is that error; anything else (the ACK, code 0) is success.
fn netlink_ack_result(msg: &[u8]) -> io::Result<()> {
    // nlmsghdr (16 bytes), then for NLMSG_ERROR an i32 error code.
    if msg.len() >= 20 && u16::from_ne_bytes([msg[4], msg[5]]) == libc::NLMSG_ERROR as u16 {
        let code = i32::from_ne_bytes([msg[16], msg[17], msg[18], msg[19]]);
        if code != 0 {
            return Err(io::Error::from_raw_os_error(code.saturating_neg()));
        }
    }
    Ok(())
}

/// Attach `prog_fd` to `ifindex` over netlink, only if no XDP program is
/// attached there yet (`XDP_FLAGS_UPDATE_IF_NOEXIST`; `EBUSY` otherwise).
fn netlink_attach_xdp_with_flags(ifindex: u32, prog_fd: RawFd, flags: u32) -> io::Result<RawFd> {
    netlink_send_xdp(&netlink_attach_request(ifindex, prog_fd, flags))?;
    Ok(prog_fd)
}

/// The request [`netlink_attach_xdp_with_flags`] sends.
fn netlink_attach_request(ifindex: u32, prog_fd: RawFd, flags: u32) -> Vec<u8> {
    build_xdp_setlink_request(ifindex, prog_fd, flags | XDP_FLAGS_UPDATE_IF_NOEXIST, None)
}

/// Detach `prog_fd` from `ifindex`, attached over netlink in `flags`' mode,
/// only if it is still the attached program (`XDP_FLAGS_REPLACE` with
/// `IFLA_XDP_EXPECTED_FD`, Linux 5.7+): a program someone attached since is
/// left alone (`EEXIST`).
pub fn netlink_detach_xdp(ifindex: u32, prog_fd: RawFd, flags: u32) -> io::Result<()> {
    netlink_send_xdp(&netlink_detach_request(ifindex, prog_fd, flags))
}

/// The request [`netlink_detach_xdp`] sends.
fn netlink_detach_request(ifindex: u32, prog_fd: RawFd, flags: u32) -> Vec<u8> {
    build_xdp_setlink_request(
        ifindex,
        -1,
        // The mode bits never include REPLACE: `+` is `|` here.
        (flags & XDP_FLAGS_MODES) + XDP_FLAGS_REPLACE,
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
            // The same errors as the data path's attach (ERANGE included).
            Err(e) if is_mode_unsupported(&e) => attach(ifindex, prog_fd, XDP_FLAGS_SKB_MODE),
            Err(e) => Err(e),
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

/// Whether a native attach failed because the driver cannot run this
/// program natively, so generic mode is worth trying: no native XDP
/// (`EOPNOTSUPP`, `ENOTSUPP`, `ENOSYS`), a refused configuration (`EINVAL`),
/// or an MTU too large for a single-buffer program (`ERANGE`, as veth says).
fn is_mode_unsupported(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EOPNOTSUPP | libc::EINVAL | libc::ENOSYS | libc::ERANGE | 524 /* ENOTSUPP */)
    )
}

/// A program attached by [`attach_for_mode`].
struct Attached {
    prog: AutoCloseFd,
    frags: bool,
    frags_refused: Option<String>,
    /// Why native mode was refused, when auto mode fell back to generic.
    native_refused: Option<String>,
    attachment: XdpAttachment,
    flags: u32,
}

/// Why [`attach_for_mode`] failed: loading a program, or attaching it.
#[derive(Debug)]
enum AttachErr {
    Load(io::Error),
    Attach(io::Error),
}

/// Load a program for each XDP mode in turn and attach it: `flags`, or for
/// `0` native (driver) mode, then generic (skb) mode if the driver has none.
///
/// `load(frags)` loads the program, multi-buffer-aware (`frags`) or not,
/// and says which it loaded. Native mode gets the multi-buffer-aware
/// program, as a jumbo-MTU link needs it there (#542). Generic mode gets
/// the single-buffer one: generic XDP attaches at any MTU (it linearises),
/// and a frags-aware program makes it copy each frame that lacks headroom
/// into page-pool pages instead of growing its head, which is expected to
/// cost more (not measured: an earlier veth run's raw data was not kept;
/// #545). A program whose attach failed is closed before the next is
/// loaded. When auto mode falls back to generic, the native refusal is
/// kept for the startup line.
fn attach_for_mode(
    ifindex: u32,
    flags: u32,
    mut load: impl FnMut(bool) -> io::Result<Loaded>,
    mut attach_with: impl FnMut(u32, RawFd, u32) -> io::Result<RawFd>,
) -> Result<Attached, AttachErr> {
    let modes: &[u32] = if flags != 0 {
        &[flags]
    } else {
        &[XDP_FLAGS_DRV_MODE, XDP_FLAGS_SKB_MODE]
    };
    let mut last: Option<io::Error> = None;
    for &mode in modes {
        let (fd, frags, frags_refused) =
            load(mode & XDP_FLAGS_SKB_MODE == 0).map_err(AttachErr::Load)?;
        let prog = AutoCloseFd(fd);
        match attach_xdp_tracked_with(ifindex, fd, mode, &mut attach_with) {
            Ok((attachment, flags)) => {
                return Ok(Attached {
                    prog,
                    frags,
                    frags_refused,
                    native_refused: last.map(|e| e.to_string()),
                    attachment,
                    flags,
                })
            }
            // Only a driver without native XDP moves on to generic mode.
            Err(e) if flags == 0 && is_mode_unsupported(&e) => last = Some(e),
            Err(e) => return Err(AttachErr::Attach(e)),
        }
    }
    Err(AttachErr::Attach(last.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::Unsupported, "no XDP mode attached")
    })))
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
    attach_xdp_tracked_with(ifindex, prog_fd, flags, bpf_attach_xdp_with_flags)
}

/// [`attach_xdp_tracked`] with the attach call (`bpf_attach_xdp_with_flags`)
/// passed in.
fn attach_xdp_tracked_with(
    ifindex: u32,
    prog_fd: RawFd,
    flags: u32,
    mut attach_with: impl FnMut(u32, RawFd, u32) -> io::Result<RawFd>,
) -> io::Result<(XdpAttachment, u32)> {
    let mut attach = |f: u32| -> io::Result<XdpAttachment> {
        let fd = attach_with(ifindex, prog_fd, f)?;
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

/// Whether any of `queue_fds`' sockets is not a descriptor (negative).
fn any_invalid_fd(queue_fds: &[(u32, RawFd)]) -> bool {
    queue_fds.iter().any(|&(_, fd)| fd < 0)
}

/// The status a failed attach reports: no privilege, or not supported.
fn failure_status(e: &io::Error) -> BpfFilterStatus {
    match e.raw_os_error() {
        Some(libc::EPERM | libc::EACCES) => BpfFilterStatus::FallbackUnprivileged,
        _ => BpfFilterStatus::Unsupported,
    }
}

/// RAII container for loaded eBPF redirect map and XDP program.
pub struct XdpRedirectFilter {
    map_fd: RawFd,
    prog_fd: RawFd,
    attachment: XdpAttachment,
    attached_flags: u32,
    /// Loaded with `BPF_F_XDP_HAS_FRAGS` (#542).
    frags: bool,
    /// Why the kernel refused the frags-aware program, when it was asked
    /// for (native mode) and the single-buffer one loaded instead.
    frags_refused: Option<String>,
    /// Why native mode was refused, when auto mode fell back to generic.
    native_refused: Option<String>,
}

impl XdpRedirectFilter {
    /// Constructs a new `XdpRedirectFilter` from existing raw map and program file descriptors.
    pub fn new(map_fd: RawFd, prog_fd: RawFd) -> Self {
        Self {
            map_fd,
            prog_fd,
            attachment: XdpAttachment::None,
            attached_flags: 0,
            frags: false,
            frags_refused: None,
            native_refused: None,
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

    /// Whether the program was loaded with `BPF_F_XDP_HAS_FRAGS` (#542).
    pub fn frags(&self) -> bool {
        self.frags
    }

    /// Why the frags-aware program was refused, when it was asked for and
    /// the single-buffer one loaded instead.
    pub fn frags_refused(&self) -> Option<&str> {
        self.frags_refused.as_deref()
    }

    /// Why native mode was refused, when auto mode fell back to generic.
    pub fn native_refused(&self) -> Option<&str> {
        self.native_refused.as_deref()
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
        Self::attach_inner(ifname, queue_fds, flags, |map_fd, _| {
            bpf_prog_load_xdp_max_len(listen_port, map_fd, max_frame).map(|fd| (fd, false, None))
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
        Self::attach_inner(ifname, queue_fds, flags, |map_fd, frags| {
            load_filtered_using(&spec.for_mode(map_fd, frags), prog_load)
        })
    }

    fn attach_inner(
        ifname: &str,
        queue_fds: &[(u32, RawFd)],
        flags: u32,
        mut load: impl FnMut(RawFd, bool) -> io::Result<Loaded>,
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
        let a = attach_for_mode(
            ifindex,
            flags,
            |frags| load(map_fd, frags).map_err(|e| ctx("load XDP program", e)),
            bpf_attach_xdp_with_flags,
        )
        .map_err(|e| match e {
            AttachErr::Load(e) => e,
            AttachErr::Attach(e) => ctx(&format!("attach XDP program to {ifname}"), e),
        })?;
        Ok(Self {
            map_fd: map_guard.into_raw(),
            prog_fd: a.prog.into_raw(),
            attachment: a.attachment,
            attached_flags: a.flags,
            frags: a.frags,
            frags_refused: a.frags_refused,
            native_refused: a.native_refused,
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

    /// The kernel's id of the attached program (as `ip link` and
    /// `bpftool prog` show it, #564), or `None` if it cannot be read.
    pub fn prog_id(&self) -> Option<u32> {
        known_prog_id(bpf_prog_id(self.prog_fd))
    }

    /// Detach the program and close the descriptors now (#564). A
    /// `BPF_LINK_CREATE` link detaches when its fd closes, which cannot
    /// fail. A netlink detach that fails leaves the filter as it was,
    /// still attached and holding its descriptors, so the caller can keep
    /// using it; one that finds the program gone already (the interface
    /// was removed, or another program replaced it) counts as done.
    /// Netlink detach needs `XDP_FLAGS_REPLACE` (Linux 5.7); older kernels
    /// refuse it with `EINVAL`.
    pub fn detach(&mut self) -> io::Result<()> {
        self.detach_with(netlink_detach_xdp)
    }

    /// [`Self::detach`] with the netlink detach (`netlink_detach_xdp`)
    /// passed in.
    fn detach_with(
        &mut self,
        detach: impl FnOnce(u32, RawFd, u32) -> io::Result<()>,
    ) -> io::Result<()> {
        if let XdpAttachment::Netlink { ifindex, flags } = self.attachment {
            if self.prog_fd >= 0 {
                if let Err(e) = detach(ifindex, self.prog_fd, flags) {
                    if !detach_found_it_gone(&e) {
                        return Err(e);
                    }
                }
            }
            self.attachment = XdpAttachment::None;
        }
        // Closes a link (detaching it) and the descriptors.
        let _ = self.release(|_, _, _| Ok(()));
        Ok(())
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
        if any_invalid_fd(queue_fds) {
            return Err(BpfFilterStatus::Unsupported);
        }
        Self::try_attach(
            ifname,
            listen_port,
            queue_fds,
            flags,
            XDP_REDIRECT_MAX_FRAME_DEFAULT,
        )
        .map_err(|e| failure_status(&e))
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

/// Whether a failed detach was reported already (once per process: a daemon
/// that keeps failing to detach would otherwise repeat it).
static DETACH_REPORTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The line for a failed detach, the first time (`None` after that).
fn detach_failure_note(ifindex: u32, e: &io::Error) -> Option<String> {
    if DETACH_REPORTED.swap(true, std::sync::atomic::Ordering::Relaxed) {
        return None;
    }
    Some(format!(
        "yipd: warning: driver=xdp: could not detach the XDP program from ifindex {ifindex}: \
         {e}; it may still be attached (ip link set dev <if> xdp off)"
    ))
}

impl Drop for XdpRedirectFilter {
    fn drop(&mut self) {
        if let Some((ifindex, e)) = self.release(netlink_detach_xdp) {
            if let Some(note) = detach_failure_note(ifindex, &e) {
                eprintln!("{note}");
            }
        }
    }
}

impl XdpRedirectFilter {
    /// Detach the program (a netlink attachment with `detach`, which is
    /// [`netlink_detach_xdp`] on drop) and close the descriptors.
    /// Returns a netlink detach's error (the program may still be attached).
    fn release(
        &mut self,
        detach: impl FnOnce(u32, RawFd, u32) -> io::Result<()>,
    ) -> Option<(u32, io::Error)> {
        let mut failed = None;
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
                    failed = detach(ifindex, self.prog_fd, flags)
                        .err()
                        .map(|e| (ifindex, e));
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
        failed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_prog_id_is_known_only_when_read_and_not_zero() {
        assert_eq!(known_prog_id(Ok(135)), Some(135));
        assert_eq!(known_prog_id(Ok(0)), None);
        assert_eq!(
            known_prog_id(Err(io::Error::from_raw_os_error(libc::EBADF))),
            None
        );
    }

    use std::cell::RefCell;

    /// An ifindex no interface has.
    const NO_SUCH_IFINDEX: u32 = 0x7fff_fff0;

    fn errno(e: &io::Error) -> Option<i32> {
        e.raw_os_error()
    }

    #[test]
    fn cvt_fails_only_on_negative() {
        assert_eq!(cvt(0).unwrap(), 0);
        assert_eq!(cvt(5).unwrap(), 5);
        assert!(cvt(-1).is_err());
    }

    #[test]
    fn delete_of_a_missing_key_is_done() {
        let absent = Err(io::Error::from_raw_os_error(libc::ENOENT));
        assert!(ok_if_absent(absent).is_ok());
        let bad = ok_if_absent(Err(io::Error::from_raw_os_error(libc::EBADF)));
        assert_eq!(errno(&bad.unwrap_err()), Some(libc::EBADF));
        assert!(ok_if_absent(Ok(())).is_ok());
    }

    // Each of these fails both as root (EINVAL, EBADF) and not (EPERM).
    #[test]
    fn map_syscalls_report_failure() {
        assert!(bpf_map_create(u32::MAX, 0, 0, 0).is_err());
        assert!(bpf_map_update(-1, &[0; 4], &[0; 4]).is_err());
        assert!(bpf_map_delete(-1, &[0; 4]).is_err());
    }

    #[test]
    fn program_loads_report_failure() {
        assert!(prog_load(&[], 0, None).is_err());
        assert!(load_with_log(&[]).is_err());
        assert!(bpf_prog_load_xdp(4529, -1).is_err());
        assert!(bpf_prog_load_xdp_max_len(4529, -1, 1500).is_err());
        let spec = XdpFilterSpec {
            listen_port: 4529,
            xsk_map_fd: -1,
            mac_map_fd: -1,
            local_v4_fd: Some(-1),
            local_v6_fd: None,
            max_frame: 1500,
            frags: false,
            linear_only: false,
        };
        assert!(bpf_prog_load_xdp_filtered(&spec).is_err());
    }

    /// A real fd (on /dev/null) standing in for a loaded program, so the
    /// attach code may close it.
    fn null_fd() -> RawFd {
        use std::os::fd::IntoRawFd;
        std::fs::File::open("/dev/null").unwrap().into_raw_fd()
    }

    #[test]
    fn a_spec_is_frags_aware_only_when_it_and_the_mode_both_want_it() {
        let spec = |frags| XdpFilterSpec {
            listen_port: 4529,
            xsk_map_fd: -1,
            mac_map_fd: 4,
            local_v4_fd: Some(5),
            local_v6_fd: Some(6),
            max_frame: 1500,
            frags,
            linear_only: false,
        };
        for (asked, mode, want) in [
            (true, true, true),
            (true, false, false),
            (false, true, false),
            (false, false, false),
        ] {
            let s = spec(asked).for_mode(9, mode);
            assert_eq!(s.frags, want, "asked {asked}, mode {mode}");
            assert_eq!(
                s,
                XdpFilterSpec {
                    xsk_map_fd: 9,
                    frags: want,
                    ..spec(asked)
                }
            );
        }
    }

    #[test]
    fn the_public_fallback_attach_takes_the_same_errors_as_the_data_path() {
        for errno in [
            libc::EOPNOTSUPP,
            libc::EINVAL,
            libc::ENOSYS,
            libc::ERANGE,
            524,
        ] {
            let mut modes = Vec::new();
            let r = attach_xdp_with_fallback_impl(7, 3, 0, |_, _, m| {
                modes.push(m);
                if m == XDP_FLAGS_DRV_MODE {
                    Err(io::Error::from_raw_os_error(errno))
                } else {
                    Ok(11)
                }
            });
            assert_eq!(r.unwrap(), 11, "errno {errno}");
            assert_eq!(modes, vec![XDP_FLAGS_DRV_MODE, XDP_FLAGS_SKB_MODE]);
        }
        let r = attach_xdp_with_fallback_impl(7, 3, 0, |_, _, _| {
            Err(io::Error::from_raw_os_error(libc::EPERM))
        });
        assert_eq!(r.unwrap_err().raw_os_error(), Some(libc::EPERM));
    }

    #[test]
    fn a_filter_reports_whether_its_program_is_frags_aware() {
        let mut f = XdpRedirectFilter::new(-1, -1);
        assert!(!f.frags());
        assert_eq!(f.frags_refused(), None);
        f.frags = true;
        assert!(f.frags());
        f.frags_refused = Some("refused".into());
        assert_eq!(f.frags_refused(), Some("refused"));
        assert_eq!(f.native_refused(), None);
        f.native_refused = Some("no native".into());
        assert_eq!(f.native_refused(), Some("no native"));
    }

    #[test]
    fn a_refused_frags_program_is_reported_through_the_attach() {
        let a = attach_for_mode(
            7,
            XDP_FLAGS_DRV_MODE,
            |_| Ok((null_fd(), false, Some("Invalid argument".to_string()))),
            |_, p, _| Ok(p),
        )
        .unwrap();
        assert!(!a.frags);
        assert_eq!(a.frags_refused.as_deref(), Some("Invalid argument"));
    }

    #[test]
    fn native_mode_gets_the_frags_program_and_generic_the_single_buffer_one() {
        let eno = |n| io::Error::from_raw_os_error(n);
        // Generic only: the single-buffer program, one load.
        let loads = RefCell::new(Vec::new());
        let a = attach_for_mode(
            7,
            XDP_FLAGS_SKB_MODE,
            |f| {
                loads.borrow_mut().push(f);
                Ok((null_fd(), f, None))
            },
            |_, p, _| Ok(p),
        )
        .unwrap();
        assert_eq!(*loads.borrow(), vec![false]);
        assert_eq!((a.frags, a.flags), (false, XDP_FLAGS_SKB_MODE));

        // Native only: the frags program.
        let loads = RefCell::new(Vec::new());
        let a = attach_for_mode(
            7,
            XDP_FLAGS_DRV_MODE,
            |f| {
                loads.borrow_mut().push(f);
                Ok((null_fd(), f, None))
            },
            |_, p, _| Ok(p),
        )
        .unwrap();
        assert_eq!(*loads.borrow(), vec![true]);
        assert_eq!((a.frags, a.flags), (true, XDP_FLAGS_DRV_MODE));
        assert!(matches!(
            a.attachment,
            XdpAttachment::Netlink { ifindex: 7, .. }
        ));

        // Auto, native works: one frags program.
        let loads = RefCell::new(Vec::new());
        let modes = RefCell::new(Vec::new());
        let a = attach_for_mode(
            7,
            0,
            |f| {
                loads.borrow_mut().push(f);
                Ok((null_fd(), f, None))
            },
            |_, p, m| {
                modes.borrow_mut().push(m);
                Ok(p)
            },
        )
        .unwrap();
        assert_eq!(*loads.borrow(), vec![true]);
        assert_eq!(*modes.borrow(), vec![XDP_FLAGS_DRV_MODE]);
        assert!(a.frags);
        assert_eq!(a.native_refused, None);

        // Auto, no native XDP: the frags program is dropped, a
        // single-buffer one attaches in generic mode.
        let loads = RefCell::new(Vec::new());
        let modes = RefCell::new(Vec::new());
        let a = attach_for_mode(
            7,
            0,
            |f| {
                loads.borrow_mut().push(f);
                Ok((null_fd(), f, None))
            },
            |_, p, m| {
                modes.borrow_mut().push(m);
                if m == XDP_FLAGS_DRV_MODE {
                    Err(eno(libc::EOPNOTSUPP))
                } else {
                    Ok(p)
                }
            },
        )
        .unwrap();
        assert_eq!(*loads.borrow(), vec![true, false]);
        assert_eq!(
            *modes.borrow(),
            vec![XDP_FLAGS_DRV_MODE, XDP_FLAGS_SKB_MODE]
        );
        assert_eq!((a.frags, a.flags), (false, XDP_FLAGS_SKB_MODE));
        // Why native was refused is kept for the startup line.
        assert_eq!(a.native_refused, Some(eno(libc::EOPNOTSUPP).to_string()));

        // Auto, a jumbo MTU a native single-buffer program cannot take
        // (veth says ERANGE): generic mode, the reason kept.
        let a = attach_for_mode(
            7,
            0,
            |f| Ok((null_fd(), f, None)),
            |_, p, m| {
                if m == XDP_FLAGS_DRV_MODE {
                    Err(eno(libc::ERANGE))
                } else {
                    Ok(p)
                }
            },
        )
        .unwrap();
        assert_eq!(a.flags, XDP_FLAGS_SKB_MODE);
        assert_eq!(a.native_refused, Some(eno(libc::ERANGE).to_string()));

        // Auto, native refused for another reason: no fallback.
        let loads = RefCell::new(Vec::new());
        let r = attach_for_mode(
            7,
            0,
            |f| {
                loads.borrow_mut().push(f);
                Ok((null_fd(), f, None))
            },
            |_, _, _| Err(eno(libc::EPERM)),
        );
        assert!(
            matches!(r, Err(AttachErr::Attach(ref e)) if e.raw_os_error() == Some(libc::EPERM))
        );
        assert_eq!(*loads.borrow(), vec![true]);

        // Auto, neither mode: the generic attempt's error.
        let r = attach_for_mode(
            7,
            0,
            |f| Ok((null_fd(), f, None)),
            |_, _, m| {
                Err(eno(if m == XDP_FLAGS_DRV_MODE {
                    libc::EOPNOTSUPP
                } else {
                    libc::EINVAL
                }))
            },
        );
        assert!(
            matches!(r, Err(AttachErr::Attach(ref e)) if e.raw_os_error() == Some(libc::EINVAL))
        );

        // A native attach that is refused as unsupported, when native was
        // asked for explicitly: no fallback either.
        let r = attach_for_mode(
            7,
            XDP_FLAGS_DRV_MODE,
            |f| Ok((null_fd(), f, None)),
            |_, _, _| Err(eno(libc::EOPNOTSUPP)),
        );
        assert!(
            matches!(r, Err(AttachErr::Attach(ref e)) if e.raw_os_error() == Some(libc::EOPNOTSUPP))
        );

        // A load failure is a load error.
        let r = attach_for_mode(7, 0, |_| Err(eno(libc::EACCES)), |_, p, _| Ok(p));
        assert!(matches!(r, Err(AttachErr::Load(ref e)) if e.raw_os_error() == Some(libc::EACCES)));
    }

    #[test]
    fn the_frags_program_falls_back_to_single_buffer_when_refused() {
        let spec = |frags| XdpFilterSpec {
            listen_port: 4529,
            xsk_map_fd: 3,
            mac_map_fd: 4,
            local_v4_fd: Some(5),
            local_v6_fd: None,
            max_frame: 1500,
            frags,
            linear_only: false,
        };
        let helper = |i: &[BpfInsn]| i.iter().any(|x| x.code == 0x85 && x.imm == 188);
        // Taken with the flag: one load, the frags program.
        let calls = RefCell::new(Vec::new());
        let r = load_filtered_using(&spec(true), |i, f, log| {
            calls.borrow_mut().push((helper(i), f, log.is_some()));
            Ok(9)
        });
        assert_eq!(r.unwrap(), (9, true, None));
        assert_eq!(*calls.borrow(), vec![(true, BPF_F_XDP_HAS_FRAGS, false)]);

        // Refused (a kernel before 5.18): the single-buffer program,
        // without the flag.
        let calls = RefCell::new(Vec::new());
        let r = load_filtered_using(&spec(true), |i, f, log| {
            calls.borrow_mut().push((helper(i), f, log.is_some()));
            if f == 0 {
                Ok(8)
            } else {
                Err(io::Error::from_raw_os_error(libc::EINVAL))
            }
        });
        assert_eq!(
            r.unwrap(),
            (
                8,
                false,
                Some(io::Error::from_raw_os_error(libc::EINVAL).to_string())
            )
        );
        assert_eq!(
            *calls.borrow(),
            vec![(true, BPF_F_XDP_HAS_FRAGS, false), (false, 0, false)]
        );

        // Not asked for: one load, no flag.
        let calls = RefCell::new(Vec::new());
        let r = load_filtered_using(&spec(false), |i, f, log| {
            calls.borrow_mut().push((helper(i), f, log.is_some()));
            Ok(7)
        });
        assert_eq!(r.unwrap(), (7, false, None));
        assert_eq!(*calls.borrow(), vec![(false, 0, false)]);

        // Both refused: the single-buffer program's error, with its
        // verifier log retry.
        let calls = RefCell::new(Vec::new());
        let r = load_filtered_using(&spec(true), |_, f, log| {
            calls.borrow_mut().push((f, log.is_some()));
            Err(io::Error::from_raw_os_error(libc::EINVAL))
        });
        assert!(r.is_err());
        assert_eq!(
            *calls.borrow(),
            vec![(BPF_F_XDP_HAS_FRAGS, false), (0, false), (0, true)]
        );
        assert_eq!(BPF_F_XDP_HAS_FRAGS, 32);
        assert_eq!(BPF_FUNC_XDP_GET_BUFF_LEN, 188);
    }

    #[test]
    fn verifier_refusal_is_retried_with_the_log() {
        // Loaded at once: one call, no log.
        let calls = RefCell::new(Vec::new());
        let r = load_with_log_using(&[], |_, log| {
            calls.borrow_mut().push(log.map(|l| l.len()));
            Ok(7)
        });
        assert_eq!(r.unwrap(), 7);
        assert_eq!(*calls.borrow(), vec![None]);

        // Not a verifier refusal: no retry.
        let calls = RefCell::new(Vec::new());
        let r = load_with_log_using(&[], |_, log| {
            calls.borrow_mut().push(log.map(|l| l.len()));
            Err(io::Error::from_raw_os_error(libc::EPERM))
        });
        assert_eq!(errno(&r.unwrap_err()), Some(libc::EPERM));
        assert_eq!(*calls.borrow(), vec![None]);

        // EINVAL: retried with a 64 KiB log, whose last three lines (up to
        // the NUL) end the error.
        let calls = RefCell::new(Vec::new());
        let r = load_with_log_using(&[], |_, log| {
            calls.borrow_mut().push(log.as_ref().map(|l| l.len()));
            match log {
                None => Err(io::Error::from_raw_os_error(libc::EINVAL)),
                Some(l) => {
                    let text = b"l1\nl2\nl3\nl4\n\0junk";
                    l[..text.len()].copy_from_slice(text);
                    Err(io::Error::from_raw_os_error(libc::EACCES))
                }
            }
        });
        let e = r.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        assert!(e.to_string().ends_with("; verifier: l2 | l3 | l4"), "{e}");
        assert_eq!(*calls.borrow(), vec![None, Some(64 * 1024)]);

        // EACCES, then the retry loads.
        let calls = RefCell::new(0);
        let r = load_with_log_using(&[], |_, log| {
            *calls.borrow_mut() += 1;
            match log {
                None => Err(io::Error::from_raw_os_error(libc::EACCES)),
                Some(_) => Ok(9),
            }
        });
        assert_eq!(r.unwrap(), 9);
        assert_eq!(*calls.borrow(), 2);
    }

    fn nlmsg(ty: u16, code: i32, len: usize) -> Vec<u8> {
        let mut m = vec![0u8; len.max(20)];
        m[0..4].copy_from_slice(&(len as u32).to_ne_bytes());
        m[4..6].copy_from_slice(&ty.to_ne_bytes());
        m[16..20].copy_from_slice(&code.to_ne_bytes());
        m.truncate(len);
        m
    }

    #[test]
    fn netlink_reply_parsing() {
        let error = libc::NLMSG_ERROR as u16;
        assert!(netlink_ack_result(&nlmsg(error, 0, 36)).is_ok(), "ACK");
        let e = netlink_ack_result(&nlmsg(error, -libc::EBUSY, 36)).unwrap_err();
        assert_eq!(errno(&e), Some(libc::EBUSY));
        // Exactly the header and the code.
        let e = netlink_ack_result(&nlmsg(error, -libc::EEXIST, 20)).unwrap_err();
        assert_eq!(errno(&e), Some(libc::EEXIST));
        // Not an error message, whatever follows the header.
        assert!(netlink_ack_result(&nlmsg(libc::RTM_NEWLINK, -1, 36)).is_ok());
        // Too short to hold a code.
        assert!(netlink_ack_result(&nlmsg(error, -1, 8)).is_ok());
        assert!(netlink_ack_result(&[]).is_ok());
    }

    #[test]
    fn netlink_requests() {
        let skb = XDP_FLAGS_SKB_MODE;
        // Attach never replaces: NOEXIST is set, whatever was passed.
        assert_eq!(
            netlink_attach_request(7, 42, skb),
            build_xdp_setlink_request(7, 42, skb | XDP_FLAGS_UPDATE_IF_NOEXIST, None)
        );
        assert_eq!(
            netlink_attach_request(7, 42, skb | XDP_FLAGS_UPDATE_IF_NOEXIST),
            build_xdp_setlink_request(7, 42, skb | XDP_FLAGS_UPDATE_IF_NOEXIST, None)
        );
        // Detach sets fd -1 in the same mode, replacing only `prog_fd`.
        assert_eq!(
            netlink_detach_request(7, 42, skb | XDP_FLAGS_UPDATE_IF_NOEXIST),
            build_xdp_setlink_request(7, -1, skb | XDP_FLAGS_REPLACE, Some(42))
        );
        assert_eq!(
            netlink_detach_request(7, 42, XDP_FLAGS_DRV_MODE | XDP_FLAGS_HW_MODE),
            build_xdp_setlink_request(
                7,
                -1,
                XDP_FLAGS_DRV_MODE | XDP_FLAGS_HW_MODE | XDP_FLAGS_REPLACE,
                Some(42)
            )
        );
        assert_eq!(XDP_FLAGS_MODES, 0b1110);
        // nlmsg_flags: a request, acknowledged; IFLA_XDP is nested.
        let req = netlink_attach_request(7, 42, skb);
        let flags = u16::from_ne_bytes([req[6], req[7]]);
        assert_eq!(i32::from(flags), libc::NLM_F_REQUEST | libc::NLM_F_ACK);
        let ty = u16::from_ne_bytes([req[34], req[35]]);
        assert_eq!(i32::from(ty), libc::NLA_F_NESTED | 43);
    }

    // RTM_SETLINK or BPF_LINK_CREATE on no interface fails as root (ENODEV,
    // EBADF) and not (EPERM).
    #[test]
    fn netlink_attach_and_detach_report_failure() {
        assert!(netlink_attach_xdp_with_flags(NO_SUCH_IFINDEX, 0, XDP_FLAGS_SKB_MODE).is_err());
        assert!(netlink_detach_xdp(NO_SUCH_IFINDEX, 0, XDP_FLAGS_SKB_MODE).is_err());
        assert!(attach_xdp_tracked(NO_SUCH_IFINDEX, -1, 0).is_err());
    }

    #[test]
    fn mode_unsupported_errors() {
        for e in [
            libc::EOPNOTSUPP,
            libc::EINVAL,
            libc::ENOSYS,
            libc::ERANGE,
            524,
        ] {
            assert!(is_mode_unsupported(&io::Error::from_raw_os_error(e)), "{e}");
        }
        for e in [libc::EPERM, libc::EBUSY, libc::EEXIST] {
            assert!(
                !is_mode_unsupported(&io::Error::from_raw_os_error(e)),
                "{e}"
            );
        }
        assert!(!is_mode_unsupported(&io::Error::other("no errno")));
    }

    #[test]
    fn tracked_attach_modes() {
        let (ifindex, prog_fd) = (9, 5);
        let netlink = |flags| XdpAttachment::Netlink { ifindex, flags };
        // An explicit mode is tried alone; the program fd back means netlink.
        let calls = RefCell::new(Vec::new());
        let r = attach_xdp_tracked_with(ifindex, prog_fd, XDP_FLAGS_SKB_MODE, |i, p, f| {
            calls.borrow_mut().push((i, p, f));
            Ok(prog_fd)
        });
        assert_eq!(
            r.unwrap(),
            (netlink(XDP_FLAGS_SKB_MODE), XDP_FLAGS_SKB_MODE)
        );
        assert_eq!(
            *calls.borrow(),
            vec![(ifindex, prog_fd, XDP_FLAGS_SKB_MODE)]
        );

        // Auto: native first; a new fd back is a link.
        let calls = RefCell::new(Vec::new());
        let r = attach_xdp_tracked_with(ifindex, prog_fd, 0, |_, _, f| {
            calls.borrow_mut().push(f);
            Ok(99)
        });
        assert_eq!(r.unwrap(), (XdpAttachment::Link(99), XDP_FLAGS_DRV_MODE));
        assert_eq!(*calls.borrow(), vec![XDP_FLAGS_DRV_MODE]);

        // Native unsupported: generic.
        let calls = RefCell::new(Vec::new());
        let r = attach_xdp_tracked_with(ifindex, prog_fd, 0, |_, _, f| {
            calls.borrow_mut().push(f);
            if f == XDP_FLAGS_DRV_MODE {
                Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP))
            } else {
                Ok(prog_fd)
            }
        });
        assert_eq!(
            r.unwrap(),
            (netlink(XDP_FLAGS_SKB_MODE), XDP_FLAGS_SKB_MODE)
        );
        assert_eq!(
            *calls.borrow(),
            vec![XDP_FLAGS_DRV_MODE, XDP_FLAGS_SKB_MODE]
        );

        // Any other native failure is final.
        let calls = RefCell::new(Vec::new());
        let r = attach_xdp_tracked_with(ifindex, prog_fd, 0, |_, _, f| {
            calls.borrow_mut().push(f);
            Err(io::Error::from_raw_os_error(libc::EPERM))
        });
        assert_eq!(errno(&r.unwrap_err()), Some(libc::EPERM));
        assert_eq!(*calls.borrow(), vec![XDP_FLAGS_DRV_MODE]);
    }

    #[test]
    fn mode_names() {
        assert_eq!(xdp_mode_name(0), "auto");
        assert_eq!(xdp_mode_name(XDP_FLAGS_UPDATE_IF_NOEXIST), "auto");
        assert_eq!(xdp_mode_name(XDP_FLAGS_DRV_MODE), "native");
        assert_eq!(xdp_mode_name(XDP_FLAGS_SKB_MODE), "generic");
        assert_eq!(xdp_mode_name(XDP_FLAGS_HW_MODE), "offload");
        assert_eq!(
            xdp_mode_name(XDP_FLAGS_SKB_MODE | XDP_FLAGS_DRV_MODE),
            "generic"
        );
        assert_eq!(xdp_mode_name(XDP_FLAGS_MODES), "offload");
    }

    #[test]
    fn filter_spec_takes_the_new_xsk_map() {
        let spec = XdpFilterSpec {
            listen_port: 1,
            xsk_map_fd: 3,
            mac_map_fd: 4,
            local_v4_fd: Some(5),
            local_v6_fd: Some(6),
            max_frame: 7,
            frags: false,
            linear_only: false,
        };
        assert_eq!(
            spec.with_xsk_map(10),
            XdpFilterSpec {
                xsk_map_fd: 10,
                ..spec
            }
        );
    }

    #[test]
    fn attach_failure_status() {
        assert!(!any_invalid_fd(&[]));
        assert!(!any_invalid_fd(&[(0, 0), (1, 5)]));
        assert!(any_invalid_fd(&[(0, 5), (1, -1)]));
        for e in [libc::EPERM, libc::EACCES] {
            assert_eq!(
                failure_status(&io::Error::from_raw_os_error(e)),
                BpfFilterStatus::FallbackUnprivileged
            );
        }
        assert_eq!(
            failure_status(&io::Error::from_raw_os_error(libc::ENODEV)),
            BpfFilterStatus::Unsupported
        );
        assert_eq!(
            failure_status(&io::Error::other("no errno")),
            BpfFilterStatus::Unsupported
        );
    }

    /// A connected `AF_UNIX` pair: (end the filter owns, end the test keeps).
    fn sock_pair() -> (RawFd, RawFd) {
        let mut fds = [0; 2];
        // SAFETY: `fds` is a valid 2-element array for socketpair(2).
        let rc = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        assert_eq!(rc, 0);
        (fds[0], fds[1])
    }

    /// Whether the other end of `kept` is closed (and close `kept`). Robust
    /// to the closed descriptor number being reused: the peer socket itself
    /// is gone.
    fn peer_closed(kept: RawFd) -> bool {
        // SAFETY: `kept` is an open socket; one byte from a live buffer.
        let n = unsafe {
            libc::send(
                kept,
                [0u8].as_ptr().cast::<libc::c_void>(),
                1,
                libc::MSG_NOSIGNAL,
            )
        };
        let closed = n < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EPIPE);
        // SAFETY: the test owns `kept`.
        unsafe { libc::close(kept) };
        closed
    }

    fn filter(map_fd: RawFd, prog_fd: RawFd, attachment: XdpAttachment) -> XdpRedirectFilter {
        XdpRedirectFilter {
            map_fd,
            prog_fd,
            attachment,
            attached_flags: XDP_FLAGS_SKB_MODE,
            frags: false,
            frags_refused: None,
            native_refused: None,
        }
    }

    #[test]
    fn attached_flags_reports_the_mode() {
        let f = filter(-1, -1, XdpAttachment::None);
        assert_eq!(f.attached_flags(), XDP_FLAGS_SKB_MODE);
    }

    #[test]
    fn drop_closes_the_link_map_and_program() {
        let (link, link_kept) = sock_pair();
        let (map, map_kept) = sock_pair();
        let (prog, prog_kept) = sock_pair();
        drop(filter(map, prog, XdpAttachment::Link(link)));
        assert!(peer_closed(link_kept), "link fd closed");
        assert!(peer_closed(map_kept), "map fd closed");
        assert!(peer_closed(prog_kept), "program fd closed");
    }

    #[test]
    #[cfg_attr(miri, ignore = "socketpair")]
    fn a_failed_detach_keeps_the_filter_attached() {
        let attachment = XdpAttachment::Netlink {
            ifindex: 9,
            flags: XDP_FLAGS_SKB_MODE,
        };
        let (map, map_kept) = sock_pair();
        let (prog, prog_kept) = sock_pair();
        let mut f = filter(map, prog, attachment);
        let e = f
            .detach_with(|_, _, _| Err(io::Error::from_raw_os_error(libc::EBUSY)))
            .unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::EBUSY));
        assert_eq!(f.attachment(), attachment);
        assert_eq!((f.map_fd(), f.prog_fd()), (map, prog));
        assert!(!peer_closed(map_kept) && !peer_closed(prog_kept));

        // Pre-5.7 kernels refuse XDP_FLAGS_REPLACE: kept as well.
        assert!(f
            .detach_with(|_, _, _| Err(io::Error::from_raw_os_error(libc::EINVAL)))
            .is_err());
        assert_eq!(f.attachment(), attachment);
        // A later detach that works finishes the job (and keeps Drop from
        // running the real netlink detach on the made-up ifindex).
        f.detach_with(|_, _, _| Ok(())).unwrap();
        assert_eq!(f.attachment(), XdpAttachment::None);
        assert_eq!((f.map_fd(), f.prog_fd()), (-1, -1));

        // Our program is gone already (interface removed, or replaced):
        // done, and the descriptors are closed.
        for gone in [libc::ENODEV, libc::EEXIST] {
            let (map, map_kept) = sock_pair();
            let (prog, prog_kept) = sock_pair();
            let mut f = filter(map, prog, attachment);
            f.detach_with(|i, p, fl| {
                assert_eq!((i, p, fl), (9, prog, XDP_FLAGS_SKB_MODE));
                Err(io::Error::from_raw_os_error(gone))
            })
            .unwrap();
            assert_eq!(f.attachment(), XdpAttachment::None, "errno {gone}");
            assert_eq!((f.map_fd(), f.prog_fd()), (-1, -1));
            assert!(peer_closed(map_kept) && peer_closed(prog_kept));
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "socketpair")]
    fn detaching_a_link_closes_it() {
        let (link, link_kept) = sock_pair();
        let (map, _mk) = sock_pair();
        let (prog, _pk) = sock_pair();
        let mut f = filter(map, prog, XdpAttachment::Link(link));
        f.detach().unwrap();
        assert_eq!(f.attachment(), XdpAttachment::None);
        assert!(peer_closed(link_kept), "link fd closed");
    }

    #[test]
    fn release_detaches_only_its_own_netlink_program() {
        let attachment = XdpAttachment::Netlink {
            ifindex: 9,
            flags: XDP_FLAGS_DRV_MODE,
        };
        let (map, map_kept) = sock_pair();
        let (prog, prog_kept) = sock_pair();
        let mut f = filter(map, prog, attachment);
        let mut detached = Vec::new();
        assert!(f
            .release(|i, p, fl| {
                detached.push((i, p, fl));
                Ok(())
            })
            .is_none());
        assert_eq!(detached, vec![(9, prog, XDP_FLAGS_DRV_MODE)]);
        assert_eq!(f.attachment(), XdpAttachment::None);
        assert_eq!((f.map_fd(), f.prog_fd()), (-1, -1));
        assert!(peer_closed(map_kept));
        assert!(peer_closed(prog_kept));

        // No program fd (given away): nothing to name, so no detach.
        let mut f = filter(-1, -1, attachment);
        let mut called = false;
        assert!(f
            .release(|_, _, _| {
                called = true;
                Ok(())
            })
            .is_none());
        assert!(!called);

        // A failed detach is handed back, with the interface.
        let (map, _mk) = sock_pair();
        let (prog, _pk) = sock_pair();
        let mut f = filter(map, prog, attachment);
        let (i, e) = f
            .release(|_, _, _| Err(io::Error::from_raw_os_error(libc::EBUSY)))
            .unwrap();
        assert_eq!((i, e.raw_os_error()), (9, Some(libc::EBUSY)));
        assert_eq!(f.attachment(), XdpAttachment::None);
    }

    #[test]
    fn a_failed_detach_is_reported_once() {
        let e = io::Error::from_raw_os_error(libc::EBUSY);
        let first = detach_failure_note(4, &e).unwrap();
        assert!(first.contains("ifindex 4"), "{first}");
        assert!(first.contains("xdp off"), "{first}");
        assert_eq!(detach_failure_note(4, &e), None);
    }
}
