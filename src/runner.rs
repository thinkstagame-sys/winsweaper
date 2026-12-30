use crate::targets::App;
use std::process::Command;

/// Phase 1: run the native uninstaller and wait for its exit code.
pub fn uninstall(app: &App) -> Result<(), String> {
    let status = command(app)?.status().map_err(|e| format!("cannot start uninstaller: {e}"))?;
    let code = status.code().unwrap_or(-1);
    println!("uninstaller exit code: {code}");
    // 3010 / 1641 are Windows Installer "success, reboot needed".
    if status.success() || (cfg!(windows) && [3010, 1641].contains(&code)) {
        Ok(())
    } else {
        Err("uninstaller failed or was cancelled; leftovers untouched (admin rights needed?)".into())
    }
}

#[cfg(windows)]
fn command(app: &App) -> Result<Command, String> {
    use std::os::windows::process::CommandExt;
    let mut s = app.command.clone();
    // MSI entries often say /I{GUID} (modify); /X uninstalls.
    if s.to_lowercase().starts_with("msiexec") {
        s = s.replace("/I{", "/X{").replace("/i{", "/X{");
    }
    let mut c = Command::new("cmd");
    c.raw_arg(format!("/S /C \"{s}\""));
    Ok(c)
}

#[cfg(not(windows))]
fn command(app: &App) -> Result<Command, String> {
    if cfg!(target_os = "macos") {
        let path = app.command.strip_prefix("trash ").ok_or("bad entry")?;
        crate::sweeper::trash(std::path::Path::new(path))?;
        return Ok(Command::new("true"));
    }
    let mut words = app.command.split(' ');
    let mut c = Command::new(words.next().ok_or("empty command")?);
    c.args(words);
    Ok(c)
}
