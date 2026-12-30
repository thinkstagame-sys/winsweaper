# VicSweeper

    vicsweeper list firefox
    vicsweeper remove "Some App"            # preview, runs nothing
    vicsweeper remove "Some App" --purge    # uninstall, then move Safe leftovers to Trash

Run `vicsweeper` for all options. Audit log and .reg backups: `~/.vicsweeper/<timestamp>/`.
To roll back: restore from the Recycle Bin/Trash and double-click the .reg files.
Uninstalling the app itself (Phase 1) cannot be rolled back.

## Build
    cargo build --release

Smaller, nightly (needs `rustup component add rust-src`):

    cargo +nightly build --release -Z build-std=std,panic_abort -Z build-std-features=panic_immediate_abort --target x86_64-pc-windows-msvc

Newer nightlies replace that feature with `RUSTFLAGS="-Zunstable-options -Cpanic=immediate-abort"`.
Expect a few hundred KB on stable (icon included) and noticeably less on nightly (estimates).
Optional `upx --best --lzma` shrinks further, but antivirus false positives are common for packed
uninstallers, startup is slower and code signing must come after packing.

`no_std` is not used: files and processes would need hand-written OS bindings for little gain.

## Limits
- Matching is by name, so leftovers under vendor folders or other names are missed.
- Some Windows uninstallers return before they finish; wait for them, then use `--skip-uninstall --purge`.
- Run as administrator for machine-wide apps. 64-bit Windows only.
- Not scanned: services, scheduled tasks, Snap and Homebrew packages.
