use std::{env, path::PathBuf, process::Command};

pub struct App {
    pub name: String,
    pub command: String,
}

pub fn norm(s: &str) -> String {
    s.chars().filter(|c| c.is_alphanumeric()).flat_map(char::to_lowercase).collect()
}

pub fn output(cmd: &str, args: &[&str]) -> Option<String> {
    let o = Command::new(cmd).args(args).output().ok()?;
    o.status.success().then(|| String::from_utf8_lossy(&o.stdout).into_owned())
}

pub const UNINSTALL_KEYS: [&str; 3] = [
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall",
];

/// Windows: ARP registry entries. Linux: dpkg + flatpak. macOS: /Applications.
pub fn installed() -> Vec<App> {
    let mut v = Vec::new();
    let mut add = |name: &str, command: String| v.push(App { name: name.into(), command });
    if cfg!(windows) {
        for key in UNINSTALL_KEYS {
            let text = output("reg", &["query", key, "/s"]).unwrap_or_default();
            let (mut name, mut cmd) = (String::new(), String::new());
            for line in text.lines().chain(["HKEY"]) {
                if line.starts_with("HKEY") {
                    if !name.is_empty() && !cmd.is_empty() {
                        add(&name, cmd.clone());
                    }
                    name.clear();
                    cmd.clear();
                } else if let Some((k, val)) = line.trim().split_once("    REG_") {
                    let val = val.split_once("    ").map_or("", |x| x.1);
                    match k {
                        "DisplayName" => name = val.into(),
                        "UninstallString" => cmd = val.into(),
                        _ => {}
                    }
                }
            }
        }
    } else if cfg!(target_os = "macos") {
        for e in std::fs::read_dir("/Applications").into_iter().flatten().flatten() {
            if let Some(n) = e.file_name().to_string_lossy().strip_suffix(".app") {
                add(n, format!("trash {}", e.path().display()));
            }
        }
    } else {
        let dpkg = output("dpkg-query", &["-W", "-f=${Package} ${Essential} ${Priority}\n"]);
        for l in dpkg.unwrap_or_default().lines() {
            let p: Vec<&str> = l.split(' ').collect();
            // Essential and base-system packages are never offered.
            if p.len() == 3 && p[1] != "yes" && !["required", "important"].contains(&p[2]) {
                add(p[0], format!("apt-get remove {}", p[0]));
            }
        }
        let flat = output("flatpak", &["list", "--app", "--columns=application"]);
        for id in flat.unwrap_or_default().lines() {
            add(id, format!("flatpak uninstall {id}"));
        }
    }
    v
}

fn var(k: &str) -> Option<PathBuf> {
    env::var_os(k).map(PathBuf::from).filter(|p| p.is_absolute())
}

pub fn home() -> PathBuf {
    var(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).unwrap_or_else(env::temp_dir)
}

/// Folders whose direct children may be leftovers.
pub fn bases() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if cfg!(windows) {
        for k in ["APPDATA", "LOCALAPPDATA", "ProgramData", "ProgramFiles", "ProgramFiles(x86)"] {
            v.extend(var(k));
        }
        v.extend(var("LOCALAPPDATA").map(|p| p.join("Programs")));
        for k in ["APPDATA", "ProgramData"] {
            if let Some(p) = var(k) {
                let menu = p.join(r"Microsoft\Windows\Start Menu\Programs");
                v.push(menu.join("Startup"));
                v.push(menu);
            }
        }
    } else {
        let dirs: &[&str] = if cfg!(target_os = "macos") {
            &["Library/Application Support", "Library/Caches", "Library/Preferences", "Library/Logs", "Library/LaunchAgents"]
        } else {
            &[".config", ".cache", ".local/share", ".config/autostart", ".var/app"]
        };
        v.extend(dirs.iter().map(|d| home().join(d)));
        v.push("/opt".into());
    }
    v
}
