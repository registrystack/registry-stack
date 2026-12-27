// SPDX-License-Identifier: Apache-2.0

//! Executable files that a test writes and then runs.
//!
//! A process that a parallel test starts holds a copy of every file this
//! process has open until its exec, and the system refuses to run a program
//! that is open for writing ("Text file busy"). So another process writes the
//! file, and this process never has it open.

use std::{
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

/// Write `contents` to `path` with `mode`, replacing what is there.
pub fn write_executable(path: impl AsRef<Path>, contents: impl AsRef<[u8]>, mode: u32) {
    let path = path.as_ref();
    let mut writer = Command::new("/bin/sh")
        .args(["-c", r#"cat > "$1" && chmod "$2" "$1""#, "write-executable"])
        .arg(path)
        .arg(format!("{mode:o}"))
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = writer.stdin.take().unwrap();
    stdin.write_all(contents.as_ref()).unwrap();
    drop(stdin);
    let status = writer.wait().unwrap();
    assert!(status.success(), "cannot write {}", path.display());
}

/// Copy the program `source` to `destination` with its mode.
#[allow(dead_code)]
pub fn copy_executable(source: impl AsRef<Path>, destination: impl AsRef<Path>) {
    let destination = destination.as_ref();
    let status = Command::new("cp")
        .arg("-p")
        .arg(source.as_ref())
        .arg(destination)
        .status()
        .unwrap();
    assert!(status.success(), "cannot write {}", destination.display());
}
