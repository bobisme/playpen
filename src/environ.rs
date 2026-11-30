//! The command's environment under `--profile native` (docs/sandbox-plan.md,
//! section 7.6; bn-vsa).
//!
//! The command does not inherit the caller's environment: cloud tokens,
//! `SSH_AUTH_SOCK`, proxy settings and `LD_PRELOAD` stay outside. It starts
//! from [`build`]: `HOME` (the private home), `PATH` (the caller's entries
//! that exist inside the private root), `TERM`, `LANG`, `LANGUAGE` and every
//! `LC_*` as the caller has them, and `USER` and `LOGNAME` naming the
//! command's own user. `--env NAME` passes one more of the caller's
//! variables through with the same bytes, and `--env NAME=VALUE` sets one.
//! Playpen's own variables (the fixture URL, the broker socket) are added
//! after.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::Path;

/// The command's user name inside (see `crate::root::passwd`).
pub const USER: &str = "user";

/// The `PATH` used when none of the caller's entries exists inside.
pub const FALLBACK_PATH: &str = "/usr/local/bin:/usr/bin:/bin";

/// One `--env` option.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvArg {
    /// `--env NAME`: the caller's value, if the caller has the variable.
    Pass(OsString),
    /// `--env NAME=VALUE`.
    Set(OsString, OsString),
}

/// Parses `--env NAME` or `--env NAME=VALUE`; the value is bytes, taken as
/// they are, and may be empty.
///
/// # Errors
/// When the name is empty or holds no character a shell would take as part
/// of a name.
pub fn parse(arg: &OsStr) -> Result<EnvArg, String> {
    let bytes = arg.as_bytes();
    let (name, value) = bytes
        .iter()
        .position(|b| *b == b'=')
        .map_or((bytes, None), |i| (&bytes[..i], Some(&bytes[i + 1..])));
    let valid = !name.is_empty()
        && !name[0].is_ascii_digit()
        && name.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_');
    if !valid {
        // Name the variable only: the value may be a secret.
        let shown = String::from_utf8_lossy(name);
        let shown = if value.is_some() {
            format!("{shown}=...")
        } else {
            shown.into_owned()
        };
        return Err(format!(
            "--env {shown}: a variable name is letters, digits and underscores, not starting with a digit"
        ));
    }
    let name = OsString::from_vec(name.to_vec());
    Ok(match value {
        Some(v) => EnvArg::Set(name, OsString::from_vec(v.to_vec())),
        None => EnvArg::Pass(name),
    })
}

/// The names a `--env` list adds, for the start line.
#[must_use]
pub fn names(args: &[EnvArg]) -> Vec<String> {
    args.iter()
        .map(|a| match a {
            EnvArg::Pass(n) | EnvArg::Set(n, _) => n.to_string_lossy().into_owned(),
        })
        .collect()
}

/// Whether the caller's variable `name` is kept by default.
fn kept(name: &[u8]) -> bool {
    matches!(name, b"TERM" | b"LANG" | b"LANGUAGE") || name.starts_with(b"LC_")
}

/// The command's environment: from the caller's variables `caller`, the
/// private `home`, which `PATH` entries exist inside (`exists`), and the
/// `--env` options in order (a later one wins).
#[must_use]
pub fn build<I>(
    caller: I,
    home: &Path,
    exists: impl Fn(&Path) -> bool,
    args: &[EnvArg],
) -> BTreeMap<OsString, OsString>
where
    I: IntoIterator<Item = (OsString, OsString)>,
{
    let caller: BTreeMap<OsString, OsString> = caller.into_iter().collect();
    let mut out: BTreeMap<OsString, OsString> = caller
        .iter()
        .filter(|(k, _)| kept(k.as_bytes()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let path = caller.get(OsStr::new("PATH")).map_or_else(Vec::new, |p| {
        std::env::split_paths(p)
            .filter(|d| d.is_absolute() && exists(d))
            .collect::<Vec<_>>()
    });
    let path = if path.is_empty() {
        OsString::from(FALLBACK_PATH)
    } else {
        std::env::join_paths(path).unwrap_or_else(|_| OsString::from(FALLBACK_PATH))
    };
    out.insert("PATH".into(), path);
    out.insert("HOME".into(), home.as_os_str().to_owned());
    out.insert("USER".into(), USER.into());
    out.insert("LOGNAME".into(), USER.into());
    for a in args {
        match a {
            EnvArg::Pass(n) => {
                if let Some(v) = caller.get(n) {
                    out.insert(n.clone(), v.clone());
                }
            }
            EnvArg::Set(n, v) => {
                out.insert(n.clone(), v.clone());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(s: &str) -> OsString {
        s.into()
    }

    fn caller() -> Vec<(OsString, OsString)> {
        [
            ("PATH", "/home/c/.cargo/bin:/usr/bin:relative:/nowhere"),
            ("HOME", "/home/c"),
            ("TERM", "xterm"),
            ("LANG", "en_US.UTF-8"),
            ("LC_TIME", "C"),
            ("AWS_SECRET_ACCESS_KEY", "s3cr3t"),
            ("SSH_AUTH_SOCK", "/run/user/1000/ssh"),
            ("LD_PRELOAD", "/tmp/evil.so"),
            ("https_proxy", "http://proxy:3128"),
            ("USER", "c"),
        ]
        .into_iter()
        .map(|(k, v)| (os(k), os(v)))
        .collect()
    }

    fn inside(p: &Path) -> bool {
        p == Path::new("/usr/bin") || p == Path::new("/home/c/.cargo/bin")
    }

    #[test]
    fn only_the_known_set_comes_through_by_default() {
        let env = build(caller(), Path::new("/home/c"), inside, &[]);
        let keys: Vec<&str> = env.keys().filter_map(|k| k.to_str()).collect();
        assert_eq!(
            keys,
            ["HOME", "LANG", "LC_TIME", "LOGNAME", "PATH", "TERM", "USER"]
        );
        assert_eq!(env[&os("PATH")], os("/home/c/.cargo/bin:/usr/bin"));
        assert_eq!(env[&os("USER")], os("user"));
        assert_eq!(env[&os("HOME")], os("/home/c"));
    }

    #[test]
    fn env_options_pass_a_variable_through_or_set_one() {
        let args = [
            parse(OsStr::new("AWS_SECRET_ACCESS_KEY")).unwrap_or_else(|_| EnvArg::Pass(os("x"))),
            parse(OsStr::new("NEW=a=b")).unwrap_or_else(|_| EnvArg::Pass(os("x"))),
            parse(OsStr::new("NOT_SET_BY_CALLER")).unwrap_or_else(|_| EnvArg::Pass(os("x"))),
            parse(OsStr::new("TERM=dumb")).unwrap_or_else(|_| EnvArg::Pass(os("x"))),
        ];
        let env = build(caller(), Path::new("/home/c"), inside, &args);
        assert_eq!(env[&os("AWS_SECRET_ACCESS_KEY")], os("s3cr3t"));
        assert_eq!(env[&os("NEW")], os("a=b"));
        assert_eq!(env[&os("TERM")], os("dumb"));
        assert!(!env.contains_key(&os("NOT_SET_BY_CALLER")));
    }

    #[test]
    fn values_are_bytes_and_names_are_checked() {
        let raw = OsString::from_vec(b"BIN=\xff\xfex".to_vec());
        assert_eq!(
            parse(&raw),
            Ok(EnvArg::Set(
                os("BIN"),
                OsString::from_vec(b"\xff\xfex".to_vec())
            ))
        );
        assert_eq!(
            parse(OsStr::new("EMPTY=")),
            Ok(EnvArg::Set(os("EMPTY"), os("")))
        );
        for bad in ["", "=x", "1A", "A-B", "A B=c"] {
            assert!(parse(OsStr::new(bad)).is_err(), "{bad:?}");
        }
        // The refusal names the variable, never the value.
        let e = parse(OsStr::new("1TOKEN=s3cr3t")).err().unwrap_or_default();
        assert!(e.starts_with("--env 1TOKEN=...:"), "{e}");
        assert!(!e.contains("s3cr3t"), "{e}");
    }

    #[test]
    fn a_path_with_nothing_inside_falls_back() {
        let env = build(
            vec![(os("PATH"), os("/nowhere"))],
            Path::new("/home/user"),
            inside,
            &[],
        );
        assert_eq!(env[&os("PATH")], os(FALLBACK_PATH));
        let env = build(Vec::new(), Path::new("/home/user"), inside, &[]);
        assert_eq!(env[&os("PATH")], os(FALLBACK_PATH));
    }
}
