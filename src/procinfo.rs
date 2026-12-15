//! Process facts read from the operating system, as stock herdr-core reads them.

use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

pub struct ProcessInfo {
    pub name: String,
    pub argv: Vec<String>,
    pub cwd: String,
}

fn strings(values: &[std::ffi::OsString]) -> Vec<String> {
    values
        .iter()
        .map(|value| value.to_string_lossy().into_owned())
        .filter(|value| !value.is_empty())
        .collect()
}

/// The foreground process facts herdr-core reports. `environ` is read only for
/// identity recovery and is never retained in terminal records or events.
fn process(pid: u32, environ: bool) -> Option<(sysinfo::System, Pid)> {
    let pid = Pid::from_u32(pid);
    let mut system = System::new().ok()?;
    let mut kind = ProcessRefreshKind::nothing()
        .without_tasks()
        .with_cmd(UpdateKind::Always)
        .with_cwd(UpdateKind::Always);
    if environ {
        kind = kind.with_environ(UpdateKind::Always);
    }
    system.refresh_processes_specifics(ProcessesToUpdate::Some(&[pid]), true, kind);
    system.process(pid)?;
    Some((system, pid))
}

pub fn foreground(pid: u32) -> Option<ProcessInfo> {
    let (system, pid) = process(pid, false)?;
    let process = system.process(pid)?;
    Some(ProcessInfo {
        name: process.name().to_string_lossy().into_owned(),
        argv: strings(process.cmd()),
        cwd: process
            .cwd()
            .map(|path| path.display().to_string())
            .unwrap_or_default(),
    })
}

pub fn environment(pid: u32, key: &str) -> Option<String> {
    let (system, pid) = process(pid, true)?;
    let prefix = format!("{key}=");
    system.process(pid)?.environ().iter().find_map(|value| {
        value
            .to_string_lossy()
            .strip_prefix(&prefix)
            .map(str::to_owned)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_this_process() {
        let pid = std::process::id();
        let found = foreground(pid).expect("current process");
        assert!(!found.argv.is_empty());
        assert!(!found.name.is_empty());
    }

    #[test]
    fn reads_a_child_environment() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .env("HC_PROCINFO_TEST", "yes")
            .spawn()
            .expect("sleep starts");
        let mut found = None;
        for _ in 0..20 {
            found = environment(child.id(), "HC_PROCINFO_TEST");
            if found.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(found.as_deref(), Some("yes"));
    }
}
