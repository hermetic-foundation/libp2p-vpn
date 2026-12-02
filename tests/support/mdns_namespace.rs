use std::process::Command;

pub(super) fn ip(args: &[&str]) -> String {
    let output = Command::new("ip").args(args).output().unwrap();
    assert!(
        output.status.success(),
        "ip {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

pub(super) fn namespace(test: &str, seconds: &str) -> bool {
    const OWNER: &str = "P2P_VPN_MDNS_NETWORK_POLICY_PARENT";
    let own = std::fs::read_link("/proc/self/ns/net").unwrap();
    if let Some(parent) = std::env::var_os(OWNER) {
        assert_ne!(own.as_os_str(), parent, "refusing host network mutation");
        return true;
    }
    let output = Command::new("timeout")
        .args([
            "--signal=KILL",
            seconds,
            "unshare",
            "--user",
            "--map-root-user",
            "--net",
        ])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", test, "--ignored", "--nocapture"])
        .env(OWNER, own.as_os_str())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "namespace failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    false
}
