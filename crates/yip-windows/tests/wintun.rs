//! Opening a Wintun adapter. Needs Administrator rights and `wintun.dll`
//! (its path in `YIP_WINTUN_DLL`), so it is ignored by default; the
//! Windows CI job provides both and runs it.
#![cfg(windows)]

use yip_windows::device::WintunDevice;

#[test]
#[ignore = "needs wintun.dll (YIP_WINTUN_DLL) and Administrator rights"]
fn opens_and_reopens_an_adapter() {
    let dll = std::env::var_os("YIP_WINTUN_DLL").expect("YIP_WINTUN_DLL");
    let dll = std::path::Path::new(&dll);
    let name = format!("yiptest{}", std::process::id());
    let dev = WintunDevice::open(Some(dll), &name).unwrap();
    assert_eq!(dev.name().unwrap(), name);
    let index = dev.index().unwrap();
    assert_ne!(index, 0);
    dev.shutdown().unwrap();
    drop(dev);
    // Created once, then opened by name.
    let again = WintunDevice::open(Some(dll), &name).unwrap();
    assert_eq!(again.name().unwrap(), name);
}
