//! Config file discovery for the CLI.
//!
//! Precedence (first match wins):
//! 1. `--config PATH` (explicit; must exist)
//! 2. `WNCL_CONFIG` environment variable (must exist)
//! 3. `./wncl.toml` in the current directory
//! 4. `$XDG_CONFIG_HOME/wncl/config.toml`
//! 5. `~/.config/wncl/config.toml`
//! 6. built-in defaults (no file)
//!
//! Explicit paths are hard errors when missing: silently falling
//! back to defaults would mask a typo and run with the wrong proxy
//! settings. Discovered paths are optional by definition.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use wncl_core::WnclError;
use wncl_core::config::WnclConfig;

/// Where the effective configuration came from; shown by
/// `wncl config show` so users can tell which file is in effect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigSource {
    Explicit(PathBuf),
    Env(PathBuf),
    Discovered(PathBuf),
    Defaults,
}

impl ConfigSource {
    pub fn describe(&self) -> String {
        match self {
            ConfigSource::Explicit(p) => format!("{} (--config)", p.display()),
            ConfigSource::Env(p) => format!("{} (WNCL_CONFIG)", p.display()),
            ConfigSource::Discovered(p) => format!("{} (discovered)", p.display()),
            ConfigSource::Defaults => "built-in defaults (no config file found)".to_string(),
        }
    }

    #[cfg(test)]
    pub fn path(&self) -> Option<&Path> {
        match self {
            ConfigSource::Explicit(p) | ConfigSource::Env(p) | ConfigSource::Discovered(p) => {
                Some(p)
            }
            ConfigSource::Defaults => None,
        }
    }
}

pub struct LoadedConfig {
    pub config: WnclConfig,
    pub source: ConfigSource,
}

/// Load configuration honouring `--config`, `WNCL_CONFIG`, then the
/// discovery search path.
pub fn load(explicit: Option<&Path>) -> Result<LoadedConfig, WnclError> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    load_from(
        explicit,
        std::env::var_os("WNCL_CONFIG"),
        &cwd,
        std::env::var_os("XDG_CONFIG_HOME"),
        std::env::var_os("HOME"),
    )
}

fn load_from(
    explicit: Option<&Path>,
    wncl_config_env: Option<OsString>,
    cwd: &Path,
    xdg_config_home: Option<OsString>,
    home: Option<OsString>,
) -> Result<LoadedConfig, WnclError> {
    if let Some(path) = explicit {
        return Ok(LoadedConfig {
            config: WnclConfig::load(Some(path))?,
            source: ConfigSource::Explicit(absolutize(path, cwd)),
        });
    }
    if let Some(path) = non_empty(wncl_config_env) {
        let path = PathBuf::from(path);
        return Ok(LoadedConfig {
            config: WnclConfig::load(Some(&path))?,
            source: ConfigSource::Env(absolutize(&path, cwd)),
        });
    }
    for candidate in discovery_candidates(cwd, xdg_config_home, home) {
        if candidate.is_file() {
            return Ok(LoadedConfig {
                config: WnclConfig::load(Some(&candidate))?,
                source: ConfigSource::Discovered(candidate),
            });
        }
    }
    Ok(LoadedConfig {
        config: WnclConfig::default(),
        source: ConfigSource::Defaults,
    })
}

/// Optional search path, in precedence order, duplicates removed
/// (e.g. when XDG_CONFIG_HOME is exactly `~/.config`).
fn discovery_candidates(
    cwd: &Path,
    xdg_config_home: Option<OsString>,
    home: Option<OsString>,
) -> Vec<PathBuf> {
    let mut out = vec![cwd.join("wncl.toml")];
    // The XDG spec says a relative XDG_CONFIG_HOME must be ignored;
    // honouring it would make the config depend on the cwd twice over.
    if let Some(xdg) = non_empty(xdg_config_home) {
        let xdg = PathBuf::from(xdg);
        if xdg.is_absolute() {
            out.push(xdg.join("wncl").join("config.toml"));
        }
    }
    if let Some(home) = non_empty(home) {
        out.push(
            PathBuf::from(home)
                .join(".config")
                .join("wncl")
                .join("config.toml"),
        );
    }
    out.dedup();
    out
}

fn non_empty(value: Option<OsString>) -> Option<OsString> {
    value.filter(|v| !v.is_empty())
}

fn absolutize(path: &Path, cwd: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "wncl-discovery-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_config(path: &Path, max_retries: u32) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, format!("[network]\nmax_retries = {max_retries}\n")).unwrap();
    }

    #[test]
    fn explicit_beats_env_and_discovery() {
        let root = temp_dir("explicit");
        let explicit = root.join("a.toml");
        let env_file = root.join("b.toml");
        write_config(&explicit, 1);
        write_config(&env_file, 2);
        write_config(&root.join("wncl.toml"), 3);
        let loaded = load_from(
            Some(&explicit),
            Some(env_file.into_os_string()),
            &root,
            None,
            None,
        )
        .unwrap();
        assert_eq!(loaded.config.network.max_retries, 1);
        assert!(matches!(loaded.source, ConfigSource::Explicit(_)));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn env_beats_discovery_and_missing_env_file_is_an_error() {
        let root = temp_dir("env");
        let env_file = root.join("b.toml");
        write_config(&env_file, 2);
        write_config(&root.join("wncl.toml"), 3);
        let loaded = load_from(None, Some(env_file.into_os_string()), &root, None, None).unwrap();
        assert_eq!(loaded.config.network.max_retries, 2);
        assert!(matches!(loaded.source, ConfigSource::Env(_)));
        // A WNCL_CONFIG pointing nowhere must not silently use defaults.
        let missing = root.join("nope.toml");
        assert!(load_from(None, Some(missing.into_os_string()), &root, None, None).is_err());
        // Empty WNCL_CONFIG counts as unset.
        let loaded = load_from(None, Some(OsString::new()), &root, None, None).unwrap();
        assert_eq!(loaded.config.network.max_retries, 3);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn discovery_order_cwd_then_xdg_then_home() {
        let root = temp_dir("order");
        let cwd = root.join("cwd");
        let xdg = root.join("xdg");
        let home = root.join("home");
        write_config(&home.join(".config/wncl/config.toml"), 5);
        let loaded = load_from(
            None,
            None,
            &cwd,
            Some(xdg.clone().into_os_string()),
            Some(home.clone().into_os_string()),
        )
        .unwrap();
        assert_eq!(loaded.config.network.max_retries, 5);

        write_config(&xdg.join("wncl/config.toml"), 6);
        let loaded = load_from(
            None,
            None,
            &cwd,
            Some(xdg.clone().into_os_string()),
            Some(home.clone().into_os_string()),
        )
        .unwrap();
        assert_eq!(loaded.config.network.max_retries, 6);
        assert!(loaded.source.describe().contains("discovered"));

        write_config(&cwd.join("wncl.toml"), 7);
        let loaded = load_from(
            None,
            None,
            &cwd,
            Some(xdg.into_os_string()),
            Some(home.into_os_string()),
        )
        .unwrap();
        assert_eq!(loaded.config.network.max_retries, 7);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn defaults_when_nothing_found_and_relative_xdg_ignored() {
        let root = temp_dir("defaults");
        let loaded = load_from(
            None,
            None,
            &root,
            Some(OsString::from("relative/xdg")),
            None,
        )
        .unwrap();
        assert_eq!(loaded.source, ConfigSource::Defaults);
        assert_eq!(loaded.source.path(), None);
        assert!(loaded.source.describe().contains("built-in defaults"));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn missing_explicit_file_is_an_error() {
        let root = temp_dir("missing");
        assert!(load_from(Some(&root.join("nope.toml")), None, &root, None, None).is_err());
        std::fs::remove_dir_all(&root).unwrap();
    }
}
