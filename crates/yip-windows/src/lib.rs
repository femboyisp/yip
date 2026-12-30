//! Windows system bindings for yip, kept in one crate so the `unsafe` Win32
//! calls stay out of `yipd` (which forbids `unsafe`):
//!
//! - [`pipe`]: the named pipe `yipd`'s control protocol runs over, with an
//!   explicit security descriptor ([`sddl`]), first-instance creation,
//!   remote clients rejected, and the connected client's identity read
//!   from its token.
//! - [`device`]: opening a Wintun adapter, loading `wintun.dll` only as
//!   [`dll`] allows.
//! - [`trust`]: which servers a control client accepts as `yipd`.
//! - [`group`]: which group the control group may be (a local one).
//!
//! Every `unsafe` block carries a `// SAFETY:` comment. Off Windows only
//! the rules ([`sddl`], [`trust`], [`dll`], [`group`]) are built, so they are tested
//! on every platform.

pub mod dll;
pub mod group;
pub mod netcfg;
pub mod sddl;
pub mod trust;

#[cfg(windows)]
pub mod device;
#[cfg(windows)]
pub mod pipe;
#[cfg(windows)]
pub mod service;
#[cfg(windows)]
pub mod sid;
