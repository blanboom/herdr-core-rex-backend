//! Staging files for `terminal.put` on the machine where the terminal runs.

use anyhow::{Context, Result, ensure};
use base64::Engine;
use std::io;
use std::path::{Path, PathBuf};

pub const MAX_BYTES: usize = 8 << 20;

pub fn decode(data: &str) -> Result<Vec<u8>> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(data)
        .context("data is not base64")?;
    ensure!(bytes.len() <= MAX_BYTES, "at most 8 MB per put");
    Ok(bytes)
}

/// The basename, safe on any machine; `file` if nothing is left.
pub fn clean_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or_default();
    let safe: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let safe = safe.trim_start_matches('.');
    if safe.is_empty() {
        "file".into()
    } else {
        safe.into()
    }
}

fn parts(name: &str) -> (String, String) {
    match name.rsplit_once('.').filter(|(stem, _)| !stem.is_empty()) {
        Some((stem, ext)) => (stem.to_owned(), format!(".{ext}")),
        None => (name.to_owned(), String::new()),
    }
}

pub fn stage_local(root: &Path, terminal: &str, name: &str, bytes: &[u8]) -> io::Result<PathBuf> {
    ensure_terminal(terminal).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let dir = root.join(terminal);
    std::fs::create_dir_all(&dir)?;
    let name = clean_name(name);
    let (stem, ext) = parts(&name);
    for n in 1.. {
        let file = if n == 1 {
            name.clone()
        } else {
            format!("{stem}-{n}{ext}")
        };
        let path = dir.join(file);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(mut f) => {
                use std::io::Write;
                f.write_all(bytes)?;
                return Ok(path);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    unreachable!()
}

fn ensure_terminal(terminal: &str) -> Result<()> {
    ensure!(
        !terminal.is_empty()
            && terminal.len() <= 64
            && terminal
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-'),
        "bad terminal id for a put"
    );
    Ok(())
}

fn random_hex() -> Result<String> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).context("cannot make a put filename")?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// A collision-proof remote name. Remote shells cannot cheaply probe-and-create
/// atomically in one redirection; the random part makes a collision a safe error.
pub fn remote_name(name: &str) -> Result<String> {
    const MAX_REMOTE_FILENAME: usize = 255;
    const RANDOM_LEN: usize = 17; // '-' plus sixteen hex digits

    let name = clean_name(name);
    let (mut stem, mut ext) = parts(&name);
    // Extremely long extensions are not useful enough to sacrifice the whole
    // stem to. Ordinary extensions (.png included) always survive unchanged.
    if ext.len() > 64 {
        ext.truncate(64);
    }
    let budget = MAX_REMOTE_FILENAME
        .saturating_sub(RANDOM_LEN)
        .saturating_sub(ext.len())
        .max(1);
    if stem.len() > budget {
        stem.truncate(budget);
    }
    if stem.is_empty() {
        stem = "file".into();
    }
    Ok(format!("{stem}-{}{ext}", random_hex()?))
}

/// The endpoint-specific upload namespace. Rex terminal ids restart at t1 on
/// every server, so the terminal id alone is not unique across two local
/// endpoints or two Rex servers reached through the same SSH account.
pub fn namespace(saved_file: &Path) -> String {
    let stem = saved_file
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("core");
    let hash = stem.bytes().fold(0xcbf29ce484222325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x100000001b3)
    });
    let safe: String = stem
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(24)
        .collect();
    let safe = safe.trim_matches('-');
    if safe.is_empty() {
        format!("core-{hash:016x}")
    } else {
        format!("{safe}-{hash:016x}")
    }
}

pub fn check_remote_parts(terminal: &str, filename: &str) -> Result<()> {
    ensure_terminal(terminal)?;
    ensure!(
        !filename.is_empty()
            && filename.len() <= 255
            && filename
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')),
        "bad put filename"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_safe_but_keep_extensions() {
        assert_eq!(clean_name("../a b/c.PNG"), "c.PNG");
        assert_eq!(clean_name("..."), "file");
        assert_eq!(clean_name("a/b\\c"), "c");
    }

    #[test]
    fn local_puts_do_not_replace() {
        let root = std::env::temp_dir().join(format!("hc-put-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let first = stage_local(&root, "t1", "image.png", b"one").unwrap();
        let second = stage_local(&root, "t1", "image.png", b"two").unwrap();
        assert_ne!(first, second);
        assert_eq!(std::fs::read(&first).unwrap(), b"one");
        assert_eq!(std::fs::read(&second).unwrap(), b"two");
        assert_eq!(first.extension().and_then(|e| e.to_str()), Some("png"));
        assert_eq!(second.extension().and_then(|e| e.to_str()), Some("png"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn remote_names_are_random_and_safe() {
        let a = remote_name("../image.png").unwrap();
        let b = remote_name("../image.png").unwrap();
        assert_ne!(a, b);
        assert!(a.starts_with("image-"));
        assert!(a.ends_with(".png"));
        check_remote_parts("t1", &a).unwrap();
    }

    #[test]
    fn long_remote_names_are_shortened_not_rejected() {
        let long = format!("{}.png", "a".repeat(300));
        let name = remote_name(&long).unwrap();
        assert!(name.len() <= 255, "{}", name.len());
        assert!(name.ends_with(".png"));
        check_remote_parts("t1", &name).unwrap();
    }

    #[test]
    fn upload_namespaces_are_safe_and_endpoint_specific() {
        let a = namespace(Path::new("/state/aaaaaaaaaaaaaaaa.json"));
        let b = namespace(Path::new("/state/rex-host-one.json"));
        assert_ne!(a, b);
        for value in [a, b] {
            assert!(value.len() <= 42);
            assert!(
                value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            );
        }
    }
}
