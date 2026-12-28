use std::collections::HashSet;
use std::ffi::{CString, OsStr};
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};
use std::process::{self, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

use crate::policy::Policy;

pub struct Audit {
    id: String,
    file: Option<File>,
}

impl Audit {
    pub fn open(path: Option<&Path>, policy: &Policy) -> io::Result<Self> {
        let Some(path) = path else {
            return Ok(Self::worker(String::new()));
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?;
        let file = create_log(path, policy)
            .map_err(|e| io::Error::new(e.kind(), format!("cannot create --log {path:?}: {e}")))?;
        Ok(Self {
            id: format!("{}-{}", process::id(), now.as_nanos()),
            file: Some(file),
        })
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn output(&self) -> io::Result<Stdio> {
        match &self.file {
            Some(file) => Ok(file.try_clone()?.into()),
            None => Ok(Stdio::null()),
        }
    }

    pub fn worker(id: String) -> Self {
        Self { id, file: None }
    }

    pub fn event(&self, kind: &str, mut fields: Value) -> io::Result<()> {
        if self.id.is_empty() {
            return Ok(());
        }
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?;
        fields["event"] = kind.into();
        fields["run_id"] = self.id.as_str().into();
        fields["timestamp_ms"] = (timestamp.as_millis() as u64).into();
        // Keep each record together in one append, including the newline.
        let mut line = serde_json::to_vec(&fields)?;
        line.push(b'\n');
        match self.file.as_ref() {
            Some(mut file) => file.write_all(&line),
            None => io::stdout().lock().write_all(&line),
        }
    }
}

fn open_component(parent: &File, name: &OsStr, flags: libc::c_int) -> io::Result<File> {
    let name = CString::new(name.as_bytes())?;
    // SAFETY: parent and name are live; openat returns a new owned fd on success.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            0o600 as libc::c_int,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn create_log(path: &Path, policy: &Policy) -> io::Result<File> {
    let filename = path
        .file_name()
        .filter(|_| !path.as_os_str().as_bytes().ends_with(b"/"))
        .filter(|_| !path.as_os_str().as_bytes().ends_with(b"/."))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "expected a new file name"))?;
    let mut grants = HashSet::new();
    for grant in policy.grants() {
        let meta = grant.host.symlink_metadata()?;
        grant.verify(&meta)?;
        grants.insert((meta.dev(), meta.ino()));
    }

    // Pin each directory without following links. Compare identities, not spellings,
    // so alternate case and other aliases cannot place the log inside a grant.
    let path = std::path::absolute(path)?;
    let mut parent = File::open("/")?;
    let mut ancestors = Vec::new();
    for component in path.parent().unwrap().components().skip(1) {
        parent = open_component(
            &parent,
            component.as_os_str(),
            libc::O_RDONLY | libc::O_DIRECTORY,
        )?;
        if component == Component::ParentDir {
            ancestors.pop();
        } else {
            let meta = parent.metadata()?;
            ancestors.push((meta.dev(), meta.ino()));
        }
    }
    if ancestors.iter().any(|id| grants.contains(id)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "audit log must be outside all grants",
        ));
    }
    // Exclusive creation also rules out existing files, including config and file grants.
    open_component(
        &parent,
        filename,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_APPEND,
    )
}
