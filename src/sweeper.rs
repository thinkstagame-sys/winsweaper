use crate::{report::Log, targets::{self, norm, output}};
use std::{fs, path::{Path, PathBuf}};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Risk { Safe, Review, Blocked }

/// A file path, a registry key (`is_key`), or a registry value (`value`).
pub struct Item {
    pub path: String,
    pub value: Option<String>,
    pub is_key: bool,
    pub risk: Risk,
}

impl Item {
    pub fn label(&self) -> String {
        match &self.value {
            Some(v) => format!("{} [{v}]", self.path),
            None => self.path.clone(),
        }
    }
}

/// Vendor and system names that are never removed as a whole.
const RESERVED: &[&str] = &["microsoft", "windows", "google", "apple", "mozilla", "adobe", "intel", "nvidia", "amd",
    "commonfiles", "windowsapps", "system32", "classes", "policies", "wow6432node", "programs", "startup",
    "autostart", "systemd", "temp", "local", "vicsweeper"];

pub fn protected(p: &Path) -> bool {
    let mut roots: Vec<PathBuf> = ["/System", "/usr", "/bin", "/sbin", "/etc", "/lib", "/lib64", "/boot", "/var/lib", "/Library/Apple"]
        .iter().map(PathBuf::from).collect();
    if cfg!(windows) {
        for (k, sub) in [("SystemRoot", ""), ("ProgramFiles", "Common Files"), ("ProgramFiles(x86)", "Common Files"),
            ("ProgramFiles", "WindowsApps"), ("ProgramData", "Microsoft")] {
            if let Some(v) = std::env::var_os(k) {
                roots.push(PathBuf::from(v).join(sub));
            }
        }
    }
    let low = |p: &Path| PathBuf::from(if cfg!(windows) { p.to_string_lossy().to_lowercase() } else { p.to_string_lossy().into_owned() });
    let l = low(p);
    let reserved = p.file_name().map_or(true, |n| RESERVED.contains(&norm(&n.to_string_lossy()).as_str()));
    reserved || roots.iter().any(|r| l.starts_with(low(r))) || p == targets::home() || targets::bases().iter().any(|b| b == p)
}

fn score(candidate: &str, app: &str) -> Option<Risk> {
    let (c, a) = (norm(candidate), norm(app));
    if c == a { Some(Risk::Safe) } else if a.len() >= 4 && c.contains(&a) { Some(Risk::Review) } else { None }
}

/// Phase 2: find leftovers.
pub fn scan(app: &str) -> Vec<Item> {
    let mut v = Vec::new();
    for base in targets::bases() {
        for e in fs::read_dir(&base).into_iter().flatten().flatten() {
            let Ok(kind) = e.file_type() else { continue };
            let path = e.path();
            let name = if kind.is_dir() { Some(e.file_name()) } else { path.file_stem().map(Into::into) };
            let Some(mut risk) = name.and_then(|n| score(&n.to_string_lossy(), app)) else { continue };
            // Links are never followed or removed; non-Unicode paths cannot be audited.
            if kind.is_symlink() || protected(&path) || path.to_str().is_none() {
                risk = Risk::Blocked;
            }
            v.push(Item { path: path.to_string_lossy().into_owned(), value: None, is_key: false, risk });
        }
    }
    if cfg!(windows) {
        registry(app, &mut v);
    }
    v
}

/// Registry queries plug in here (services and scheduled tasks would go alongside).
fn registry(app: &str, v: &mut Vec<Item>) {
    for (root, risk) in [(r"HKCU\Software", Risk::Safe), (r"HKLM\SOFTWARE", Risk::Review), (r"HKLM\SOFTWARE\WOW6432Node", Risk::Review)] {
        for line in output("reg", &["query", root]).unwrap_or_default().lines() {
            let Some((_, name)) = line.rsplit_once('\\') else { continue };
            if score(name, app) == Some(Risk::Safe) {
                let risk = if RESERVED.contains(&norm(name).as_str()) { Risk::Blocked } else { risk };
                v.push(Item { path: format!("{root}\\{name}"), value: None, is_key: true, risk });
            }
        }
    }
    for hive in ["HKCU", "HKLM"] {
        let key = format!(r"{hive}\Software\Microsoft\Windows\CurrentVersion\Run");
        for line in output("reg", &["query", &key]).unwrap_or_default().lines() {
            let Some((name, _)) = line.trim().split_once("    REG_") else { continue };
            if let Some(risk) = score(name, app) {
                v.push(Item { path: key.clone(), value: Some(name.into()), is_key: false, risk });
            }
        }
    }
}

pub fn purge(app: &str, items: &[Item], approved: &[String]) -> Result<(), String> {
    let todo: Vec<&Item> = items.iter()
        .filter(|i| i.risk == Risk::Safe || (i.risk == Risk::Review && approved.contains(&i.label())))
        .collect();
    if todo.is_empty() {
        println!("Nothing approved for removal of {app}.");
        return Ok(());
    }
    let mut log = Log::create()?;
    for i in &todo {
        log.write("planned", i)?; // full manifest on disk before anything is touched
    }
    let mut failed = 0;
    for (n, i) in todo.iter().enumerate() {
        let result = if i.is_key || i.value.is_some() {
            let backup = log.dir.join(format!("backup{n}.reg")).display().to_string();
            output("reg", &["export", &i.path, &backup, "/y"]).ok_or("registry backup failed").and_then(|_| {
                let mut a = vec!["delete", i.path.as_str(), "/f"];
                if let Some(v) = &i.value {
                    a.extend(["/v", v.as_str()]);
                }
                output("reg", &a).ok_or("reg delete failed (admin rights?)")
            }).map(drop).map_err(String::from)
        } else {
            trash(Path::new(&i.path))
        };
        match result {
            Ok(()) => log.write("removed", i)?,
            Err(e) => {
                failed += 1;
                eprintln!("{}: {e}", i.label());
                log.write("failed", i)?;
            }
        }
    }
    println!("Removed {} of {}. Audit and backups: {}", todo.len() - failed, todo.len(), log.dir.display());
    if failed == 0 { Ok(()) } else { Err(format!("{failed} item(s) failed")) }
}

/// Recycle Bin via shell32 (64-bit struct layout). Never falls back to permanent deletion.
#[cfg(windows)]
pub fn trash(p: &Path) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    #[repr(C)]
    struct Op { hwnd: usize, func: u32, from: *const u16, to: *const u16, flags: u16, aborted: i32, map: usize, title: *const u16 }
    #[link(name = "shell32")]
    extern "system" { fn SHFileOperationW(op: *mut Op) -> i32; }
    let from: Vec<u16> = p.as_os_str().encode_wide().chain([0, 0]).collect();
    // ALLOWUNDO | NOCONFIRMATION | SILENT | NOERRORUI | WANTNUKEWARNING
    let mut op = Op { hwnd: 0, func: 3, from: from.as_ptr(), to: std::ptr::null(), flags: 0x4454, aborted: 0, map: 0, title: std::ptr::null() };
    let rc = unsafe { SHFileOperationW(&mut op) };
    if rc == 0 && op.aborted == 0 { Ok(()) } else { Err(format!("Recycle Bin error {rc} (file in use?)")) }
}

#[cfg(not(windows))]
pub fn trash(p: &Path) -> Result<(), String> {
    let mac = cfg!(target_os = "macos");
    let root = targets::home().join(if mac { ".Trash" } else { ".local/share/Trash" });
    let files = if mac { root.clone() } else { root.join("files") };
    fs::create_dir_all(&files).map_err(|e| e.to_string())?;
    let base = p.file_name().ok_or("no file name")?.to_string_lossy();
    let mut name = base.to_string();
    let mut n = 1;
    while files.join(&name).symlink_metadata().is_ok() {
        n += 1;
        name = format!("{base}.{n}");
    }
    if !mac {
        let info = root.join("info");
        fs::create_dir_all(&info).map_err(|e| e.to_string())?;
        let enc: String = p.to_string_lossy().bytes().map(|b| {
            if b.is_ascii_alphanumeric() || b"/-_.".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }
        }).collect();
        // ponytail: no DeletionDate (std has no local-time formatting); add it if a file manager needs it.
        fs::write(info.join(format!("{name}.trashinfo")), format!("[Trash Info]\nPath={enc}\n")).map_err(|e| e.to_string())?;
    }
    fs::rename(p, files.join(name)).map_err(|e| format!("cannot move to Trash: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scoring() {
        assert_eq!(score("Foo-Bar", "foo bar"), Some(Risk::Safe));
        assert_eq!(score("foobar-beta", "FooBar"), Some(Risk::Review));
        assert_eq!(score("other", "foobar"), None);
    }
    #[test]
    fn guards() {
        assert!(protected(Path::new("/usr/bin/x")));
        assert!(protected(Path::new("/opt/google")));
        assert!(!protected(Path::new("/opt/foobar")));
    }
}
