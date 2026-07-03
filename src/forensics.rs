//! Forensic "Black Box" capture module.
//!
//! Before GhostHunter kills a process it calls `capture()` to dump:
//!   - /proc/<pid>/status  (memory maps, limits, thread counts)
//!   - /proc/<pid>/maps    (virtual memory layout)
//!   - /proc/<pid>/stack   (kernel stack, root-only)
//!   - lsof -p <pid>       (open files)
//!   - ss -tunap | grep <pid>  (network connections)
//!   - gdb --batch stack trace (if gdb is available)
//!
//! All output is written to `ghost_hunter_dumps/<pid>_<timestamp>.txt`.

use anyhow::Result;
use chrono::Utc;
use log::{info, warn};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

pub struct ForensicDump {
    pub path: PathBuf,
}

/// Capture a full forensic snapshot for `pid`.
/// `dump_dir` is the directory where the file will be written.
pub fn capture(pid: i32, process_name: &str, dump_dir: &Path) -> Result<ForensicDump> {
    fs::create_dir_all(dump_dir)?;

    let timestamp = Utc::now().format("%Y%m%d_%H%M%S");
    let filename = format!("pid_{}_{}_{}_{}.txt", pid, process_name, timestamp, "dump");
    let path = dump_dir.join(&filename);

    let mut file = File::create(&path)?;

    writeln!(file, "=== GhostHunter Forensic Dump ===")?;
    writeln!(file, "PID        : {}", pid)?;
    writeln!(file, "Process    : {}", process_name)?;
    writeln!(file, "Captured at: {}", Utc::now().to_rfc3339())?;
    writeln!(file, "=================================")?;
    writeln!(file)?;

    // /proc/<pid>/status
    append_proc_file(&mut file, pid, "status");
    // /proc/<pid>/maps
    append_proc_file(&mut file, pid, "maps");
    // /proc/<pid>/stack (requires root)
    append_proc_file(&mut file, pid, "stack");
    // /proc/<pid>/net/tcp + tcp6
    append_proc_file(&mut file, pid, "net/tcp");
    append_proc_file(&mut file, pid, "net/tcp6");

    // lsof -p <pid>
    append_command_output(&mut file, "OPEN FILES (lsof)", &["lsof", "-p", &pid.to_string()]);

    // ss network connections
    append_command_output(
        &mut file,
        "NETWORK CONNECTIONS (ss)",
        &["ss", "-tunap", &format!("pid = {}", pid)],
    );

    // gdb stack trace (best-effort)
    append_gdb_trace(&mut file, pid);

    info!(
        "Forensic dump saved: {}",
        path.display()
    );

    Ok(ForensicDump { path })
}

fn append_proc_file(file: &mut File, pid: i32, name: &str) {
    let proc_path = format!("/proc/{}/{}", pid, name);
    writeln!(file, "\n--- {} ---", proc_path).ok();
    match fs::read_to_string(&proc_path) {
        Ok(content) => {
            file.write_all(content.as_bytes()).ok();
        }
        Err(e) => {
            writeln!(file, "(could not read: {})", e).ok();
        }
    }
}

fn append_command_output(file: &mut File, label: &str, args: &[&str]) {
    writeln!(file, "\n--- {} ---", label).ok();
    if args.is_empty() {
        return;
    }
    let output = Command::new(args[0]).args(&args[1..]).output();
    match output {
        Ok(out) => {
            file.write_all(&out.stdout).ok();
            if !out.stderr.is_empty() {
                file.write_all(b"\n[stderr]\n").ok();
                file.write_all(&out.stderr).ok();
            }
        }
        Err(e) => {
            writeln!(file, "(command failed: {})", e).ok();
        }
    }
}

fn append_gdb_trace(file: &mut File, pid: i32) {
    writeln!(file, "\n--- GDB STACK TRACE ---").ok();

    // Check gdb is available
    if Command::new("gdb").arg("--version").output().is_err() {
        writeln!(file, "(gdb not available)").ok();
        return;
    }

    let pid_str = pid.to_string();
    let output = Command::new("gdb")
        .args([
            "--batch",
            "--quiet",
            "-p",
            &pid_str,
            "-ex",
            "thread apply all bt",
            "-ex",
            "detach",
        ])
        .output();

    match output {
        Ok(out) => {
            file.write_all(&out.stdout).ok();
            if !out.stderr.is_empty() {
                file.write_all(b"\n[stderr]\n").ok();
                file.write_all(&out.stderr).ok();
            }
        }
        Err(e) => {
            writeln!(file, "(gdb failed: {})", e).ok();
            warn!("gdb trace failed for PID {}: {}", pid, e);
        }
    }
}
