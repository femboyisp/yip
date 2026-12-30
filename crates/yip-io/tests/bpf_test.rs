// AF_XDP and eBPF are Linux-only.
#![cfg(target_os = "linux")]

use yip_io::af_xdp::XskSocket;
use yip_io::bpf::{
    bpf_attach_xdp_with_flags, bpf_map_create_xsk, bpf_prog_assemble_xdp, bpf_prog_load_xdp,
    BpfFilterStatus, BpfInsn, XdpRedirectFilter, XDP_FLAGS_DRV_MODE, XDP_FLAGS_HW_MODE,
    XDP_FLAGS_SKB_MODE,
};

#[test]
fn test_bpf_filter_attach_opportunistic_on_loopback() {
    let status = XdpRedirectFilter::attach_opportunistic("lo", 51820, 0, -1);
    assert!(
        status == BpfFilterStatus::FallbackUnprivileged
            || status == BpfFilterStatus::Unsupported
            || matches!(status, BpfFilterStatus::Attached(_)),
        "unexpected bpf status: {:?}",
        status
    );
}

#[test]
fn test_bpf_filter_invalid_interface() {
    let status = XdpRedirectFilter::attach_opportunistic("nonexistent_if_99", 51820, 0, -1);
    assert_eq!(status, BpfFilterStatus::Unsupported);
}

#[test]
fn test_bpf_filter_raii_and_lifecycle() {
    // Test RAII creation and dropping of synthetic file descriptors
    let filter = XdpRedirectFilter::new(-1, -1);
    assert_eq!(filter.map_fd(), -1);
    assert_eq!(filter.prog_fd(), -1);
    let (map_fd, prog_fd) = filter.into_raw();
    assert_eq!(map_fd, -1);
    assert_eq!(prog_fd, -1);
}

#[test]
fn test_bpf_insn_constructors() {
    let mov = BpfInsn::mov64_reg(6, 1);
    assert_eq!(mov.regs, (1 << 4) | 6);

    let imm = BpfInsn::mov64_imm(0, 2);
    assert_eq!(imm.imm, 2);

    let add = BpfInsn::add64_imm(4, 42);
    assert_eq!(add.imm, 42);

    let add_reg = BpfInsn::add64_reg(4, 5);
    assert_eq!(add_reg.regs, (5 << 4) | 4);
    assert_eq!(add_reg.code, 0x0f);

    let and_imm = BpfInsn::and64_imm(5, 0x0f);
    assert_eq!(and_imm.imm, 0x0f);
    assert_eq!(and_imm.code, 0x57);

    let lsh_imm = BpfInsn::lsh64_imm(5, 2);
    assert_eq!(lsh_imm.imm, 2);
    assert_eq!(lsh_imm.code, 0x67);

    let jmp_ja = BpfInsn::ja(16);
    assert_eq!(jmp_ja.off, 16);
    assert_eq!(jmp_ja.code, 0x05);

    let jmp_jeq = BpfInsn::jeq_imm(4, 10, 9);
    assert_eq!(jmp_jeq.imm, 10);
    assert_eq!(jmp_jeq.off, 9);
    assert_eq!(jmp_jeq.code, 0x15);

    let call = BpfInsn::call_helper(51);
    assert_eq!(call.imm, 51);

    let exit = BpfInsn::exit();
    assert_eq!(exit.code, 0x95);
}

#[test]
fn test_xsk_socket_bpf_filter_integration() {
    let mut sock = XskSocket::fallback();
    assert!(sock.filter().is_none());

    // Fallback socket has fd == -1, so attach_bpf_filter immediately returns Unsupported
    let status = sock.attach_bpf_filter("lo", 51820, 0);
    assert_eq!(status, BpfFilterStatus::Unsupported);
    assert!(sock.filter().is_none());
}

#[test]
fn test_direct_bpf_syscall_unprivileged_failsoft() {
    // Test direct helpers; on unprivileged systems they should return OS error (EPERM/EACCES)
    // rather than panicking or crashing.
    match bpf_map_create_xsk(64) {
        Ok(fd) => {
            assert!(fd >= 0);
            // SAFETY: Closing open file descriptor returned by successful map creation.
            unsafe {
                libc::close(fd);
            }
        }
        Err(err) => {
            assert!(
                err.raw_os_error() == Some(libc::EPERM)
                    || err.raw_os_error() == Some(libc::EACCES)
                    || err.raw_os_error() == Some(libc::ENOSYS)
            );
        }
    }

    match bpf_prog_load_xdp(51820, -1) {
        Ok(fd) => {
            assert!(fd >= 0);
            // SAFETY: Closing open file descriptor returned by successful prog load.
            unsafe {
                libc::close(fd);
            }
        }
        Err(err) => {
            assert!(
                err.raw_os_error() == Some(libc::EPERM)
                    || err.raw_os_error() == Some(libc::EACCES)
                    || err.raw_os_error() == Some(libc::EBADF)
                    || err.raw_os_error() == Some(libc::EINVAL)
                    || err.raw_os_error() == Some(libc::ENOSYS)
            );
        }
    }
}

#[test]
fn test_bpf_multi_queue_attach_opportunistic() {
    let queues = vec![(0, -1), (1, -1), (2, -1), (3, -1)];
    let status = XdpRedirectFilter::attach_multi_queue("lo", 52820, &queues);
    match status {
        BpfFilterStatus::Attached(_) => {}
        BpfFilterStatus::FallbackUnprivileged => {}
        BpfFilterStatus::Unsupported => {}
    }
}

#[test]
fn test_bpf_filter_set_socket_for_queue() {
    let mut filter = XdpRedirectFilter::new(-1, -1);
    let res = filter.set_socket_for_queue(0, 10);
    assert!(res.is_err());

    let res_neg = filter.set_socket_for_queue(1, -1);
    assert!(res_neg.is_err());
}

#[test]
fn test_bpf_multi_queue_invalid_interface() {
    let queues = vec![(0, -1)];
    let status = XdpRedirectFilter::attach_multi_queue("nonexistent_if_99", 52820, &queues);
    assert_eq!(status, BpfFilterStatus::Unsupported);
}

#[test]
fn test_xsk_socket_multi_queue_filter_integration() {
    let mut sock = XskSocket::fallback();
    let queues = vec![(0, -1), (1, -1)];
    let status = sock.attach_bpf_filter_multi_queue("lo", 52820, &queues);
    assert_eq!(status, BpfFilterStatus::Unsupported);

    let res = sock.set_bpf_filter_queue_socket(0, 5);
    assert!(res.is_err());
}

#[test]
fn test_bpf_filter_dual_stack_bytecode_validation() {
    let listen_port = 52820u16;
    let insns = bpf_prog_assemble_xdp(listen_port, 42);

    // Bytecode validation: must assemble dual-stack instructions
    assert!(
        insns.len() >= 28,
        "dual-stack bytecode must have sufficient instructions (got {})",
        insns.len()
    );

    // Verify presence of IPv4 ethertype (0x0800) and IPv6 ethertype (0x86dd)
    let eth_p_ip = (0x0800u16).to_be() as i32;
    let eth_p_ipv6 = (0x86ddu16).to_be() as i32;
    let udp_port = listen_port.to_be() as i32;

    let has_ipv4 = insns.iter().any(|insn| insn.imm == eth_p_ip);
    let has_ipv6 = insns.iter().any(|insn| insn.imm == eth_p_ipv6);
    let has_port = insns.iter().any(|insn| insn.imm == udp_port);
    let has_udp_proto = insns.iter().any(|insn| insn.imm == 17);

    assert!(has_ipv4, "bytecode must check IPv4 ethertype (0x0800)");
    assert!(has_ipv6, "bytecode must check IPv6 ethertype (0x86dd)");
    assert!(has_port, "bytecode must check UDP destination port");
    assert!(has_udp_proto, "bytecode must check IPPROTO_UDP (17)");

    // Verify all branch offsets land on valid instruction indices
    for (idx, insn) in insns.iter().enumerate() {
        // Only JMP instructions (excluding CALL and EXIT) use insn.off as jump offset
        let is_jmp = (insn.code & 0x07) == yip_io::bpf::BPF_JMP
            && insn.code != (yip_io::bpf::BPF_JMP | yip_io::bpf::BPF_CALL)
            && insn.code != (yip_io::bpf::BPF_JMP | yip_io::bpf::BPF_EXIT);
        if is_jmp && insn.off != 0 {
            let target = (idx as i64) + 1 + (insn.off as i64);
            assert!(
                target >= 0 && (target as usize) < insns.len(),
                "jump at insn {} with offset {} lands out of bounds at {}",
                idx,
                insn.off,
                target
            );
        }
    }

    // Opportunistic attachment on loopback succeeds or degrades gracefully
    let queues = vec![(0, -1)];
    let filter = XdpRedirectFilter::attach_multi_queue("lo", listen_port, &queues);
    match filter {
        BpfFilterStatus::Attached(_)
        | BpfFilterStatus::FallbackUnprivileged
        | BpfFilterStatus::Unsupported => {}
    }
}

#[test]
fn test_attach_xdp_with_fallback_invalid_interface() {
    use yip_io::bpf::{attach_xdp_with_fallback, XDP_FLAGS_SKB_MODE};
    let res_zero = attach_xdp_with_fallback(99999, -1, 0);
    assert!(res_zero.is_err());
    let res_explicit = attach_xdp_with_fallback(99999, -1, XDP_FLAGS_SKB_MODE);
    assert!(res_explicit.is_err());
}

#[test]
fn test_xdp_flags_constants_and_bpf_attach_with_flags() {
    assert_eq!(XDP_FLAGS_SKB_MODE, 1 << 1);
    assert_eq!(XDP_FLAGS_DRV_MODE, 1 << 2);
    assert_eq!(XDP_FLAGS_HW_MODE, 1 << 3);

    // Calling bpf_attach_xdp_with_flags on invalid ifindex must fail gracefully
    let res = bpf_attach_xdp_with_flags(999999, -1, XDP_FLAGS_SKB_MODE);
    assert!(res.is_err());
}

// ---- The filtering redirect program and netlink attach/detach (#531) ----

use yip_io::bpf::{
    bpf_map_create, bpf_map_delete, bpf_map_update, bpf_prog_assemble_xdp_filtered,
    bpf_prog_load_xdp_filtered, build_xdp_setlink_request, XdpFilterSpec, BPF_MAP_TYPE_ARRAY,
    BPF_MAP_TYPE_HASH, XDP_FLAGS_REPLACE, XDP_FLAGS_UPDATE_IF_NOEXIST,
};

fn spec(v4: Option<i32>, v6: Option<i32>) -> XdpFilterSpec {
    XdpFilterSpec {
        listen_port: 4529,
        xsk_map_fd: 3,
        mac_map_fd: 4,
        local_v4_fd: v4,
        local_v6_fd: v6,
        max_frame: 3840,
        frags: false,
        linear_only: false,
    }
}

/// Map fds named by `BPF_LD_IMM64` instructions with `BPF_PSEUDO_MAP_FD`.
fn map_refs(prog: &[BpfInsn]) -> Vec<i32> {
    prog.iter()
        .filter(|i| i.code == 0x18 && i.regs >> 4 == 1)
        .map(|i| i.imm)
        .collect()
}

#[test]
fn filtered_program_looks_up_only_the_families_it_takes() {
    let ipv6_ethertype = i32::from(0x86ddu16.to_be());
    let ipv4_ethertype = i32::from(0x0800u16.to_be());
    let mentions = |p: &[BpfInsn], v: i32| p.iter().any(|i| i.imm == v && i.code & 0x07 == 0x05);

    let v4_only = bpf_prog_assemble_xdp_filtered(&spec(Some(5), None));
    assert_eq!(
        map_refs(&v4_only),
        vec![5, 5, 4, 3],
        "v4 map (destination, then own-source check), MAC map, XSK map"
    );
    assert!(
        !mentions(&v4_only, ipv6_ethertype),
        "a v4-only listener never looks at IPv6"
    );

    let v6_only = bpf_prog_assemble_xdp_filtered(&spec(None, Some(6)));
    assert_eq!(map_refs(&v6_only), vec![6, 6, 4, 3]);
    assert!(!mentions(&v6_only, ipv4_ethertype));

    let dual = bpf_prog_assemble_xdp_filtered(&spec(Some(5), Some(6)));
    assert_eq!(map_refs(&dual), vec![6, 6, 5, 5, 4, 3]);

    // Every jump lands inside the program.
    for p in [&v4_only, &v6_only, &dual] {
        for (idx, i) in p.iter().enumerate() {
            let class = i.code & 0x07;
            let op = i.code & 0xf0;
            if class == 0x05 && op != 0x80 && op != 0x90 {
                let to = idx as i64 + 1 + i64::from(i.off);
                assert!(to >= 0 && (to as usize) < p.len(), "jump at {idx} to {to}");
            }
        }
        // Ends in `r0 = XDP_PASS; exit; r0 = XDP_DROP; exit`.
        assert_eq!(p[p.len() - 1], BpfInsn::exit());
        assert_eq!(p[p.len() - 2], BpfInsn::mov64_imm(0, 1));
        assert_eq!(p[p.len() - 3], BpfInsn::exit());
        assert_eq!(p[p.len() - 4], BpfInsn::mov64_imm(0, 2));
    }
}

#[test]
fn netlink_attach_never_replaces_and_detach_names_its_program() {
    assert_eq!(XDP_FLAGS_UPDATE_IF_NOEXIST, 1);
    assert_eq!(XDP_FLAGS_REPLACE, 1 << 4);
    let req = build_xdp_setlink_request(7, -1, XDP_FLAGS_SKB_MODE | XDP_FLAGS_REPLACE, Some(42));
    let ne32 = |b: &[u8], at: usize| u32::from_ne_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
    let ne16 = |b: &[u8], at: usize| u16::from_ne_bytes([b[at], b[at + 1]]);
    assert_eq!(ne32(&req, 0) as usize, req.len());
    assert_eq!(ne16(&req, 4), libc::RTM_SETLINK);
    assert_eq!(ne32(&req, 16 + 4), 7, "ifi_index");
    // IFLA_XDP (nested) at 32: fd -1, flags, expected fd 42.
    assert_eq!(ne16(&req, 34) & 0x3fff, 43);
    let mut nested = Vec::new();
    let mut off = 36;
    while off + 4 <= req.len() {
        let len = ne16(&req, off) as usize;
        nested.push((ne16(&req, off + 2), ne32(&req, off + 4)));
        off += (len + 3) & !3;
    }
    assert_eq!(
        nested,
        vec![
            (1, u32::MAX), // IFLA_XDP_FD = -1
            (3, XDP_FLAGS_SKB_MODE | XDP_FLAGS_REPLACE),
            (8, 42), // IFLA_XDP_EXPECTED_FD
        ]
    );
}

/// Each listener shape's program passes the kernel verifier: map lookups
/// keyed by packet bytes, the MAC compare, the redirect.
#[test]
#[ignore = "needs root (CAP_BPF): loads programs into the kernel"]
fn filtered_programs_pass_the_verifier() {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("skipping: needs root");
        return;
    }
    let xsk = bpf_map_create_xsk(64).expect("xsk map");
    let mac = bpf_map_create(BPF_MAP_TYPE_ARRAY, 4, 8, 1).expect("mac map");
    let v4 = bpf_map_create(BPF_MAP_TYPE_HASH, 4, 4, 16).expect("v4 map");
    let v6 = bpf_map_create(BPF_MAP_TYPE_HASH, 16, 4, 16).expect("v6 map");
    bpf_map_update(v4, &[10, 0, 0, 1], &1u32.to_ne_bytes()).unwrap();
    bpf_map_delete(v4, &[10, 0, 0, 1]).unwrap();
    bpf_map_delete(v4, &[10, 0, 0, 1]).expect("deleting a missing key is fine");
    for (frags, linear_only) in [(false, false), (true, false), (true, true)] {
        for (name, a, b) in [
            ("v4 only", Some(v4), None),
            ("v6 only", None, Some(v6)),
            ("dual stack", Some(v4), Some(v6)),
        ] {
            let (fd, loaded_frags) = bpf_prog_load_xdp_filtered(&XdpFilterSpec {
                xsk_map_fd: xsk,
                mac_map_fd: mac,
                local_v4_fd: a,
                local_v6_fd: b,
                frags,
                linear_only,
                ..spec(None, None)
            })
            .unwrap_or_else(|e| panic!("{name} (frags {frags}, linear_only {linear_only}): {e}"));
            // This kernel (5.18+) takes the multi-buffer program as asked;
            // the single-buffer one is never upgraded.
            assert_eq!(loaded_frags, frags, "{name}");
            // SAFETY: closing the program fd just loaded.
            unsafe { libc::close(fd) };
        }
    }
    for fd in [xsk, mac, v4, v6] {
        // SAFETY: closing the map fds created above.
        unsafe { libc::close(fd) };
    }
}
