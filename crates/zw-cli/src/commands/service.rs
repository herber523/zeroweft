//! `zw service install / uninstall` — renders and manages `systemd` units (Linux)
//! and `launchd` plists (macOS).

use std::fs;
use std::path::{Path, PathBuf};

use crate::commands::ServiceAction;
use crate::config::resolve_config_path;

pub const SERVICE_LABEL: &str = "dev.zeroweft.node";

/// Renders a `systemd` unit file for `zw up`.
pub fn render_systemd_unit(bin_path: &Path, config_path: &Path, is_user: bool) -> String {
    let wanted_by = if is_user {
        "default.target"
    } else {
        "multi-user.target"
    };
    let bin = bin_path.display();
    let cfg = config_path.display();
    format!(
        "[Unit]\n\
Description=zeroweft post-quantum zero-server L3 VPN\n\
After=network-online.target\n\
Wants=network-online.target\n\
\n\
[Service]\n\
Type=simple\n\
ExecStart={bin} up --config {cfg}\n\
Restart=on-failure\n\
RestartSec=5\n\
\n\
[Install]\n\
WantedBy={wanted_by}\n"
    )
}

/// Renders a macOS `launchd` plist for `zw up`.
pub fn render_launchd_plist(bin_path: &Path, config_path: &Path, is_user: bool) -> String {
    let bin = xml_escape(&bin_path.display().to_string());
    let cfg = xml_escape(&config_path.display().to_string());
    let log_dir = if is_user { "/tmp" } else { "/var/log" };
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
  <key>Label</key>\n\
  <string>{SERVICE_LABEL}</string>\n\
  <key>ProgramArguments</key>\n\
  <array>\n\
    <string>{bin}</string>\n\
    <string>up</string>\n\
    <string>--config</string>\n\
    <string>{cfg}</string>\n\
  </array>\n\
  <key>RunAtLoad</key>\n\
  <true/>\n\
  <key>KeepAlive</key>\n\
  <true/>\n\
  <key>StandardOutPath</key>\n\
  <string>{log_dir}/zeroweft.log</string>\n\
  <key>StandardErrorPath</key>\n\
  <string>{log_dir}/zeroweft.err</string>\n\
</dict>\n\
</plist>\n"
    )
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn service_unit_path(is_user: bool) -> Result<PathBuf, String> {
    #[cfg(target_os = "linux")]
    {
        if is_user {
            let home = std::env::var_os("HOME")
                .map(PathBuf::from)
                .ok_or_else(|| "HOME is not set".to_string())?;
            Ok(home.join(".config/systemd/user/zeroweft.service"))
        } else {
            Ok(PathBuf::from("/etc/systemd/system/zeroweft.service"))
        }
    }
    #[cfg(target_os = "macos")]
    {
        if is_user {
            let home = std::env::var_os("HOME")
                .map(PathBuf::from)
                .ok_or_else(|| "HOME is not set".to_string())?;
            Ok(home.join(format!("Library/LaunchAgents/{SERVICE_LABEL}.plist")))
        } else {
            Ok(PathBuf::from(format!(
                "/Library/LaunchDaemons/{SERVICE_LABEL}.plist"
            )))
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = is_user;
        Err(
            "zw service install/uninstall is supported on Linux (systemd) and macOS (launchd)"
                .to_string(),
        )
    }
}

pub fn cmd_service(action: ServiceAction) -> Result<(), String> {
    match action {
        ServiceAction::Install { config, user } => {
            let config_path = resolve_config_path(config)?;
            let bin_path = std::env::current_exe()
                .map_err(|e| format!("failed to resolve zw executable path: {e}"))?;
            let target = service_unit_path(user)?;
            let contents = if cfg!(target_os = "macos") {
                render_launchd_plist(&bin_path, &config_path, user)
            } else {
                render_systemd_unit(&bin_path, &config_path, user)
            };
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!(
                        "failed to create {} ({e}); try --user or sudo",
                        parent.display()
                    )
                })?;
            }
            fs::write(&target, contents).map_err(|e| {
                format!(
                    "failed to write service unit at {} ({e}); try --user or sudo",
                    target.display()
                )
            })?;
            println!("installed service unit: {}", target.display());
            if cfg!(target_os = "macos") {
                let prefix = if user { "" } else { "sudo " };
                println!("enable: {prefix}launchctl load -w {}", target.display());
            } else if user {
                println!("enable: systemctl --user daemon-reload && systemctl --user enable --now zeroweft");
            } else {
                println!(
                    "enable: sudo systemctl daemon-reload && sudo systemctl enable --now zeroweft"
                );
            }
            Ok(())
        }
        ServiceAction::Uninstall { user } => {
            let target = service_unit_path(user)?;
            if !target.exists() {
                println!("service unit not present: {}", target.display());
                return Ok(());
            }
            fs::remove_file(&target).map_err(|e| {
                format!(
                    "failed to remove {} ({e}); try --user or sudo",
                    target.display()
                )
            })?;
            println!("removed service unit: {}", target.display());
            if cfg!(target_os = "macos") {
                let prefix = if user { "" } else { "sudo " };
                println!(
                    "note: run `{prefix}launchctl unload {}` if still loaded",
                    target.display()
                );
            } else if user {
                println!("note: run `systemctl --user disable --now zeroweft && systemctl --user daemon-reload`");
            } else {
                println!("note: run `sudo systemctl disable --now zeroweft && sudo systemctl daemon-reload`");
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_systemd_unit_for_system_and_user() {
        let bin = Path::new("/usr/local/bin/zw");
        let cfg = Path::new("/etc/zeroweft/node.toml");
        let sys = render_systemd_unit(bin, cfg, false);
        assert!(sys.contains("ExecStart=/usr/local/bin/zw up --config /etc/zeroweft/node.toml"));
        assert!(sys.contains("WantedBy=multi-user.target"));
        assert!(sys.contains("Restart=on-failure"));

        let usr = render_systemd_unit(bin, cfg, true);
        assert!(usr.contains("WantedBy=default.target"));
    }

    #[test]
    fn renders_launchd_plist_with_xml_escaping() {
        let bin = Path::new("/opt/homebrew/bin/zw");
        let cfg = Path::new("/Users/test/a&b/node.toml");
        let plist = render_launchd_plist(bin, cfg, true);
        assert!(plist.contains("<string>dev.zeroweft.node</string>"));
        assert!(plist.contains("<string>/opt/homebrew/bin/zw</string>"));
        assert!(plist.contains("<string>/Users/test/a&amp;b/node.toml</string>"));
        assert!(plist.contains("<string>/tmp/zeroweft.log</string>"));
        assert!(plist.contains("<key>RunAtLoad</key>"));
    }
}
