//! Offline CLI contract tests: exit codes, help, completions, and
//! config discovery. No network is touched; proxy environment
//! variables are stripped so the sandbox proxy cannot leak in.

use std::path::PathBuf;
use std::process::{Command, Output};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "wncl-cli-test-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn wncl(cwd: &std::path::Path, args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_wncl"));
    cmd.args(args)
        .current_dir(cwd)
        .env("HOME", cwd)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("WNCL_CONFIG")
        .env_remove("WNCL_LOG");
    for key in [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
    ] {
        cmd.env_remove(key);
    }
    cmd.output().unwrap()
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn help_documents_env_discovery_and_exit_codes() {
    let dir = temp_dir("help");
    let out = wncl(&dir, &["--help"]);
    assert_eq!(out.status.code(), Some(0));
    let text = stdout(&out);
    for needle in [
        "HTTPS_PROXY",
        "NO_PROXY",
        "WNCL_CONFIG",
        "WNCL_LOG",
        "Exit codes: 0",
        "completions",
        "diagnose",
    ] {
        assert!(text.contains(needle), "--help missing {needle}:\n{text}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn usage_errors_exit_2() {
    let dir = temp_dir("usage");
    for args in [
        vec!["bogus-subcommand"],
        vec!["diagnose", "--format", "yaml"],
        vec!["completions", "tcsh"],
        vec!["check", "bogus-target"],
        vec!["request"],
    ] {
        let out = wncl(&dir, &args);
        assert_eq!(out.status.code(), Some(2), "args {args:?}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn completions_for_all_shells() {
    let dir = temp_dir("completions");
    for shell in ["bash", "zsh", "fish", "powershell", "elvish"] {
        let out = wncl(&dir, &["completions", shell]);
        assert_eq!(out.status.code(), Some(0), "shell {shell}");
        let text = stdout(&out);
        assert!(text.len() > 200, "shell {shell} script too short");
        assert!(text.contains("wncl"), "shell {shell} script lacks wncl");
        assert!(text.contains("diagnose"), "shell {shell} lacks diagnose");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn config_show_discovers_cwd_file_and_redacts() {
    let dir = temp_dir("discover");
    std::fs::write(
        dir.join("wncl.toml"),
        "[network]\nproxy_from_env = false\n\
         proxy_url = \"http://user:s3cret@proxy.example:3128\"\nmax_retries = 7\n",
    )
    .unwrap();
    let out = wncl(&dir, &["config", "show"]);
    assert_eq!(out.status.code(), Some(0));
    let text = stdout(&out);
    assert!(text.contains("config source:"), "{text}");
    assert!(text.contains("wncl.toml"), "{text}");
    assert!(text.contains("(discovered)"), "{text}");
    assert!(text.contains("max_retries = 7"), "{text}");
    assert!(!text.contains("s3cret"), "proxy password leaked:\n{text}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn config_show_defaults_and_explicit_missing_exit_2() {
    let dir = temp_dir("defaults");
    let out = wncl(&dir, &["config", "show"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(stdout(&out).contains("built-in defaults"));

    let out = wncl(&dir, &["--config", "nope.toml", "config", "show"]);
    assert_eq!(out.status.code(), Some(2));

    // Invalid TOML is a configuration error, not a network failure.
    std::fs::write(dir.join("bad.toml"), "[network]\nmax_retries = 99\n").unwrap();
    let out = wncl(&dir, &["--config", "bad.toml", "config", "show"]);
    assert_eq!(out.status.code(), Some(2));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn wncl_config_env_is_honoured() {
    let dir = temp_dir("env-config");
    let file = dir.join("elsewhere.toml");
    std::fs::write(&file, "[network]\nmax_retries = 4\n").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_wncl"))
        .args(["config", "show"])
        .current_dir(&dir)
        .env("HOME", &dir)
        .env("WNCL_CONFIG", &file)
        .env_remove("XDG_CONFIG_HOME")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let text = stdout(&out);
    assert!(text.contains("(WNCL_CONFIG)"), "{text}");
    assert!(text.contains("max_retries = 4"), "{text}");
    std::fs::remove_dir_all(&dir).unwrap();
}
