//! The plugin's manifest and hook file name programs by path. Nothing compiles
//! those paths, so a wrong one is found by a user whose session quietly has no
//! isopod in it: from 0.20.1 to 0.21.1 the manifest pointed the MCP server at
//! `${CLAUDE_PLUGIN_ROOT}/isopod-mcp` while the launcher sat in
//! `.claude-plugin/`, and every plugin install failed to connect.
//!
//! These tests resolve each path the way Claude Code does and require an
//! executable file at the end of it.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repo root")
}

fn read_json(rel: &str) -> serde_json::Value {
    let path = repo_root().join(rel);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// Expand `${CLAUDE_PLUGIN_ROOT}` in the program position of a command line
/// and require an executable regular file there.
fn assert_plugin_program(command: &str, named_in: &str) {
    let program = command
        .split_whitespace()
        .next()
        .expect("a program")
        .trim_matches('"');
    let rel = program
        .strip_prefix("${CLAUDE_PLUGIN_ROOT}/")
        .unwrap_or_else(|| {
            panic!("{named_in}: `{program}` must start with ${{CLAUDE_PLUGIN_ROOT}}/")
        });
    let path = repo_root().join(rel);
    let meta = std::fs::metadata(&path)
        .unwrap_or_else(|e| panic!("{named_in} names {program}, but {}: {e}", path.display()));
    assert!(meta.is_file(), "{} is not a file", path.display());
    assert!(
        meta.permissions().mode() & 0o111 != 0,
        "{} is not executable",
        path.display()
    );
}

#[test]
fn the_mcp_server_command_exists() {
    let manifest = read_json(".claude-plugin/plugin.json");
    let servers = manifest["mcpServers"].as_object().expect("mcpServers");
    assert!(!servers.is_empty());
    for (name, server) in servers {
        let command = server["command"].as_str().expect("command");
        assert_plugin_program(command, &format!("plugin.json mcpServers.{name}"));
    }
}

#[test]
fn every_hook_command_exists_and_names_a_known_handler() {
    let hooks = read_json("hooks/hooks.json");
    let events = hooks["hooks"].as_object().expect("hooks");
    let mut seen = 0;
    for (event, groups) in events {
        for group in groups.as_array().expect("matcher groups") {
            for hook in group["hooks"].as_array().expect("handlers") {
                let command = hook["command"].as_str().expect("command");
                assert_plugin_program(command, &format!("hooks.json {event}"));
                // The argument is the `isopod hook <event>` value; a typo here
                // fails open and silently disables the hook.
                let arg = command.split_whitespace().nth(1).expect("handler argument");
                assert!(
                    matches!(arg, "context" | "bash"),
                    "{event}: unknown handler `{arg}`"
                );
                seen += 1;
            }
        }
    }
    assert!(
        seen >= 3,
        "expected SessionStart, SubagentStart and PreToolUse handlers"
    );
}

/// The options the hook handlers read are the ones the manifest declares:
/// Claude Code exports `userConfig.<key>` as `CLAUDE_PLUGIN_OPTION_<KEY>`.
#[test]
fn the_manifest_declares_the_options_the_hooks_read() {
    let manifest = read_json(".claude-plugin/plugin.json");
    let config = manifest["userConfig"].as_object().expect("userConfig");
    let source =
        std::fs::read_to_string(repo_root().join("crates/cli/src/hook.rs")).expect("hook.rs");
    for key in config.keys() {
        let var = format!("CLAUDE_PLUGIN_OPTION_{}", key.to_uppercase());
        assert!(source.contains(&var), "hook.rs never reads {var}");
    }
    let modes: Vec<&str> = config["sandbox_mode"]["options"]
        .as_array()
        .expect("options")
        .iter()
        .map(|v| v.as_str().expect("string"))
        .collect();
    assert_eq!(modes, ["off", "nudge", "enforce"]);
    assert_eq!(config["sandbox_mode"]["default"], "nudge");
}
