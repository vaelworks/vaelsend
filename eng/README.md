# eng/ — repository gates

VaelSend's gates are plain Cargo commands (no script wrappers needed for
this slice):

```bash
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Notes:

- Tests are loopback-only and use ephemeral ports; they never contact
  live providers or real credentials.
- Build artifacts belong in `$NEOTALES_WORK_DIR/.cache/vaelsend/`
  (`CARGO_TARGET_DIR=~/work/.cache/vaelsend/target`) on this machine;
  `target/` is git-ignored either way.
- If a VaelJS (`vjs`) gate script is added later, it lives here and this
  README gets updated in the same change.
