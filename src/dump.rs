use anyhow::{Context, Result};
use chrono::Utc;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub fn capture_process_dump(dump_dir: &Path, pid: i32) -> Result<PathBuf> {
    fs::create_dir_all(dump_dir)
        .with_context(|| format!("failed creating dump dir {}", dump_dir.display()))?;

    let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
    let path = dump_dir.join(format!("pid_{}_{}.txt", pid, ts));

    let mut out = String::new();
    out.push_str(&format!("GhostHunter forensic dump for pid={pid}\n"));
    out.push_str(&format!("Timestamp: {}\n\n", Utc::now().to_rfc3339()));

    let status_path = format!("/proc/{pid}/status");
    let stack_path = format!("/proc/{pid}/stack");

    append_file("=== /proc status ===", &status_path, &mut out);
    append_file("=== /proc stack ===", &stack_path, &mut out);
    append_cmd(
        "=== lsof ===",
        Command::new("lsof").args(["-p", &pid.to_string()]),
        &mut out,
    );
    append_cmd(
        "=== ss -tunap ===",
        Command::new("ss").args(["-tunap"]),
        &mut out,
    );
    append_cmd(
        "=== gdb backtrace (best effort) ===",
        Command::new("gdb").args([
            "-p",
            &pid.to_string(),
            "-batch",
            "-ex",
            "thread apply all bt",
        ]),
        &mut out,
    );

    fs::write(&path, out).with_context(|| format!("failed writing dump {}", path.display()))?;
    Ok(path)
}

fn append_file(title: &str, path: &str, out: &mut String) {
    out.push_str(title);
    out.push('\n');
    match fs::read_to_string(path) {
        Ok(content) => out.push_str(&content),
        Err(err) => out.push_str(&format!("(unavailable: {err})\n")),
    };
    out.push('\n');
}

fn append_cmd(title: &str, cmd: &mut Command, out: &mut String) {
    out.push_str(title);
    out.push('\n');
    match cmd.output() {
        Ok(output) => {
            out.push_str("--- stdout ---\n");
            out.push_str(&String::from_utf8_lossy(&output.stdout));
            out.push_str("\n--- stderr ---\n");
            out.push_str(&String::from_utf8_lossy(&output.stderr));
            out.push('\n');
        }
        Err(err) => out.push_str(&format!("(command failed: {err})\n\n")),
    }
}
