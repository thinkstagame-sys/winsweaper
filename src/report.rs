use crate::sweeper::{Item, Risk};
use std::{fs, io::Write, time::{SystemTime, UNIX_EPOCH}};

fn esc(s: &str) -> String {
    let mut o = String::new();
    for c in s.chars() {
        match c {
            '"' | '\\' => { o.push('\\'); o.push(c) }
            c if (c as u32) < 32 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o
}

fn line(event: &str, i: &Item) -> String {
    format!("{{\"event\":\"{event}\",\"risk\":\"{:?}\",\"registry\":{},\"target\":\"{}\"}}", i.risk, i.value.is_some() || i.is_key, esc(&i.label()))
}

pub fn print(items: &[Item], json: bool) {
    for i in items {
        if json {
            println!("{}", line("found", i));
        } else {
            let tag = match i.risk { Risk::Safe => "SAFE   ", Risk::Review => "REVIEW ", Risk::Blocked => "BLOCKED" };
            println!("{tag} {}", i.label());
        }
    }
    println!("{} leftover(s) found", items.len());
}

pub struct Log {
    file: fs::File,
    pub dir: std::path::PathBuf,
}

impl Log {
    pub fn create() -> Result<Log, String> {
        let t = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|e| e.to_string())?.as_millis();
        let dir = crate::targets::home().join(".vicsweeper").join(t.to_string());
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let file = fs::File::create(dir.join("audit.ndjson")).map_err(|e| e.to_string())?;
        Ok(Log { file, dir })
    }
    pub fn write(&mut self, event: &str, i: &Item) -> Result<(), String> {
        writeln!(self.file, "{}", line(event, i))
            .and_then(|_| self.file.sync_data())
            .map_err(|e| format!("audit log: {e}"))
    }
}
