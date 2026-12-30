//! XDP programs are Linux-only. Off Linux this module keeps the names the
//! daemon uses, but no filter can be attached, so no
//! [`XdpRedirectFilter`] exists.

use std::os::fd::RawFd;

/// `XDP_FLAGS_SKB_MODE`, as on Linux (`yipctl` reports modes by these bits).
pub const XDP_FLAGS_SKB_MODE: u32 = 1 << 1;
/// `XDP_FLAGS_DRV_MODE`, as on Linux.
pub const XDP_FLAGS_DRV_MODE: u32 = 1 << 2;
/// `XDP_FLAGS_HW_MODE`, as on Linux.
pub const XDP_FLAGS_HW_MODE: u32 = 1 << 3;

/// Result of trying to attach an XDP filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BpfFilterStatus {
    /// Filter loaded and attached.
    Attached(RawFd),
    /// Not privileged enough.
    FallbackUnprivileged,
    /// BPF or XDP unsupported: always, here.
    Unsupported,
}

/// The name of the XDP attach mode in `flags`.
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

/// Nothing: what an [`XdpRedirectFilter`] would need to exist.
#[derive(Debug, Clone, Copy)]
enum Never {}

/// An attached XDP redirect program. Cannot be built here.
#[derive(Debug)]
pub struct XdpRedirectFilter {
    never: Never,
}

impl XdpRedirectFilter {
    /// The flags the program was attached with.
    pub fn attached_flags(&self) -> u32 {
        match self.never {}
    }

    /// Whether the frags-aware program is loaded.
    pub fn frags(&self) -> bool {
        match self.never {}
    }

    /// Why the frags-aware program was refused, if it was asked for.
    pub fn frags_refused(&self) -> Option<&str> {
        match self.never {}
    }

    /// Why native mode was refused, when auto mode fell back to generic.
    pub fn native_refused(&self) -> Option<&str> {
        match self.never {}
    }

    /// The kernel id of the loaded program.
    pub fn prog_id(&self) -> Option<u32> {
        match self.never {}
    }

    /// Detach the program and close its descriptors.
    pub fn detach(&mut self) -> std::io::Result<()> {
        match self.never {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_names_follow_the_flag_bits() {
        assert_eq!(
            xdp_mode_name(XDP_FLAGS_HW_MODE | XDP_FLAGS_SKB_MODE),
            "offload"
        );
        assert_eq!(xdp_mode_name(XDP_FLAGS_SKB_MODE), "generic");
        assert_eq!(xdp_mode_name(XDP_FLAGS_DRV_MODE), "native");
        assert_eq!(xdp_mode_name(0), "auto");
    }
}
