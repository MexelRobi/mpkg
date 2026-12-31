# mpkginfo

The optional `mpkginfo` file lives in the repository root, next to `mpkg/` and
`mpkgexec`. It uses TOML.

## Script

```toml
[script]
name = "my-install-script"
run = "pre"
```

`name` is a file in the repository root. It defaults to `mpkgexec`.
`run` is `pre` or `post`; it defaults to `post`. A pre-install script runs before
package files are deployed. A post-install script runs after deployment.

## OS-version unavailable paths

```toml
[[unavailable]]
path = "usr/local/bin/example"
recursive = true
os_versions = ["15.0", "15.0.1"]
```

`path` is relative to the `mpkg/` package directory. `recursive = true`
also excludes descendants of the path. `os_versions` contains macOS versions:
a two-component entry such as `15.0` matches every `15.0.x`; a three-component
entry matches exactly. Matching paths are skipped with a warning.
