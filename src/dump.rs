use crate::models::DumpRecord;
use anyhow::{Context, Result};
use chrono::Utc;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

pub fn capture_process_dump(pid: i32, dump_dir: &Path) -> Result<DumpRecord> {
    fs::create_dir_all(dump_dir)
        .with_context(|| format!("failed to create dump dir {}", dump_dir.display()))?;

    let captured_at = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let path = dump_dir.join(format!("pid_{}_{}.txt", pid, captured_at));
    let mut file = File::create(&path)
        .with_context(|| format!("failed to create dump file {}", path.display()))?;

    writeln!(file, "GhostHunter black-box dump")?;
    writeln!(file, "pid: {}", pid)?;
    writeln!(file, "captured_at: {}", captured_at)?;
    writeln!(file)?;

    write_proc_file(&mut file, pid, "status")?;
    write_proc_file(&mut file, pid, "stat")?;
    write_proc_file(&mut file, pid, "limits")?;
    write_proc_file(&mut file, pid, "io")?;
    write_command(
        &mut file,
        "open files",
        "lsof",
        &["-p", &pid.to_string()],
    )?;
    write_command(
        &mut file,
        "network sockets",
        "ss",
        &["-tunap"],
    )?;
    write_command(
        &mut file,
        "stack trace",
        "gdb",
        &[
            "-p",
            &pid.to_string(),
            "-batch",
            "-ex",
            "thread apply all bt",
        ],
    )?;

    Ok(DumpRecord {
        pid,
        path,
        captured_at,
    })
}

fn write_proc_file(file: &mut File, pid: i32, name: &str) -> Result<()> {
    writeln!(file, "===== /proc/{}/{} =====", pid, name)?;
    match fs::read_to_string(format!("/proc/{}/{}", pid, name)) {
        Ok(content) => writeln!(file, "{}", content)?,
        Err(err) => writeln!(file, "unavailable: {}", err)?,
    }
    writeln!(file)?;
    Ok(())
}

fn write_command(file: &mut File, title: &str, program: &str, args: &[&str]) -> Result<()> {
    writeln!(file, "===== {}: {} {} =====", title, program, args.join(" "))?;
    match run_best_effort(program, args, Duration::from_secs(8)) {
        Ok(output) => writeln!(file, "{}", output)?,
        Err(err) => writeln!(file, "unavailable: {}", err)?,
    }
    writeln!(file)?;
    Ok(())
}

fn run_best_effort(program: &str, args: &[&str], timeout: Duration) -> Result<String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("failed to run {}", program))?;

    let start = std::time::Instant::now();
    loop {
        if child.try_wait()?.is_some() {
            break;
        }
        if start.elapsed() >= timeout {
            let _ = child.kill();
            let output = child.wait_with_output()?;
            let mut combined = String::from("command timed out\n");
            combined.push_str(&combine_output(program, output));
            return Ok(combined);
        }
        thread::sleep(Duration::from_millis(100));
    }

    let output = child.wait_with_output()?;
    Ok(combine_output(program, output))
}

fn combine_output(program: &str, output: std::process::Output) -> String {
    let mut combined = String::new();
    if !output.stdout.is_empty() {
        combined.push_str(&String::from_utf8_lossy(&output.stdout));
    }
    if !output.stderr.is_empty() {
        if !combined.is_empty() {
            combined.push('\n');
        }
        combined.push_str(&String::from_utf8_lossy(&output.stderr));
    }
    if combined.is_empty() {
        combined.push_str(&format!("{} exited with status {}", program, output.status));
    }
    combined
}
