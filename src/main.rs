mod report;
mod runner;
mod sweeper;
mod targets;

const HELP: &str = "VicSweeper - uninstall apps and clean leftovers (dry-run by default)

  vicsweeper list [filter]
  vicsweeper remove <name> [options]

  --uninstall        run the native uninstaller only, then preview leftovers
  --purge            uninstall, then remove Safe leftovers (to Trash)
  --skip-uninstall   do not run the native uninstaller
  --approve <path>   also remove this Review item (repeatable)
  --yes              no confirmation prompt
  --json             NDJSON report";

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (mut pos, mut approved) = (Vec::new(), Vec::new());
    let (mut purge, mut uninstall, mut skip, mut yes, mut json) = (false, false, false, false, false);
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--purge" => purge = true,
            "--uninstall" => uninstall = true,
            "--skip-uninstall" => skip = true,
            "--yes" => yes = true,
            "--json" => json = true,
            "--approve" => approved.push(it.next().ok_or("--approve needs a path")?),
            s if s.starts_with('-') => return Err(format!("unknown option {s}\n{HELP}")),
            _ => pos.push(a),
        }
    }
    match (pos.first().map(String::as_str), pos.get(1)) {
        (Some("list"), filter) => {
            let f = filter.map_or(String::new(), |s| s.to_lowercase());
            for a in targets::installed() {
                if a.name.to_lowercase().contains(&f) {
                    println!("{}", a.name);
                }
            }
        }
        (Some("remove"), Some(name)) => {
            if targets::norm(name).len() < 3 || name.contains(['/', '\\']) {
                return Err("name needs 3+ letters or digits and no path separators".into());
            }
            let act = (purge || uninstall) && !skip;
            let found: Vec<_> = targets::installed()
                .into_iter()
                .filter(|a| a.name.eq_ignore_ascii_case(name))
                .collect();
            match found.as_slice() {
                [app] => println!("Phase 1 uninstaller: {}", app.command),
                [] => println!("Phase 1: no installed app named exactly '{name}' (try `list`)"),
                _ => return Err("several installed entries share this name; uninstall manually, then use --skip-uninstall".into()),
            }
            if (purge || uninstall) && !yes && !confirm(name)? {
                return Err("cancelled".into());
            }
            if act {
                match found.first() {
                    Some(app) => runner::uninstall(app)?, // a failure stops before Phase 2
                    None => return Err("nothing to uninstall; use --skip-uninstall to sweep only".into()),
                }
            }
            let items = sweeper::scan(name);
            report::print(&items, json);
            if purge {
                sweeper::purge(name, &items, &approved)?;
            } else {
                println!("Preview only. Nothing was removed by the sweeper; add --purge to remove.");
            }
        }
        _ => println!("{HELP}"),
    }
    Ok(())
}

fn confirm(name: &str) -> Result<bool, String> {
    println!("Type the app name to confirm:");
    let mut s = String::new();
    std::io::stdin().read_line(&mut s).map_err(|e| e.to_string())?;
    Ok(s.trim() == name)
}
