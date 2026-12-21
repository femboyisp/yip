//! Windows system bindings for yip, kept in one crate so the `unsafe` Win32
//! calls stay out of `yipd` (which forbids `unsafe`):
//!
//! - [`pipe`]: the named pipe `yipd`'s control protocol runs over, with an
//!   explicit security descriptor ([`sddl`]), first-instance creation,
//!   remote clients rejected, and the connected client's identity read
//!   from its token.
//! - [`device`]: opening a Wintun adapter.
//!
//! Every `unsafe` block carries a `// SAFETY:` comment. Off Windows only
//! [`sddl`] is built, so its rules are tested on every platform.

pub mod sddl;

#[cfg(windows)]
pub mod device;
#[cfg(windows)]
pub mod pipe;
#[cfg(windows)]
mod sid;
#[cfg(all(windows, feature = "test-support"))]
pub mod test_support;
