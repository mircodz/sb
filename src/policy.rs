use std::collections::{BTreeMap, HashSet};
use std::ffi::{CStr, OsStr};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::{fs, io};

use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    filesystem: Option<Filesystem>,
    network: Option<crate::network::Network>,
    proxy: Option<crate::network::Proxy>,
    profiles: Option<BTreeMap<String, Profile>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    filesystem: Filesystem,
    network: Option<crate::network::Network>,
    proxy: Option<crate::network::Proxy>,
}

impl Config {
    fn select(self, name: Option<&str>) -> io::Result<Profile> {
        if self.profiles.is_some()
            && (self.filesystem.is_some() || self.network.is_some() || self.proxy.is_some())
        {
            return Err(invalid("cannot mix top-level settings and [profiles]"));
        }
        let mut profiles = match (self.filesystem, self.profiles) {
            (Some(filesystem), None) if name.is_none() => {
                return Ok(Profile {
                    filesystem,
                    network: self.network,
                    proxy: self.proxy,
                });
            }
            (Some(_), None) => return Err(invalid("--profile requires a named profile config")),
            (None, Some(profiles)) if !profiles.is_empty() => profiles,
            _ => {
                return Err(invalid(
                    "expected [filesystem] or at least one named profile",
                ));
            }
        };
        for key in profiles.keys() {
            if !key.starts_with(|c: char| c.is_ascii_alphanumeric())
                || !key
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
            {
                return Err(invalid(format!("invalid profile name: {key:?}")));
            }
        }
        let name = name.ok_or_else(|| invalid("named profiles require --profile NAME"))?;
        profiles
            .remove(name)
            .ok_or_else(|| invalid(format!("unknown profile: {name:?}")))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Filesystem {
    workspace: Access,
    #[serde(default)]
    read: Vec<PathBuf>,
    #[serde(default)]
    write: Vec<PathBuf>,
    #[serde(default)]
    read_files: Vec<PathBuf>,
    #[serde(default)]
    write_files: Vec<PathBuf>,
    #[serde(default)]
    deny: Vec<PathBuf>,
    #[serde(default)]
    scratch: Vec<String>,
}

#[derive(Clone, Copy, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum Access {
    ReadOnly,
    ReadWrite,
}

pub struct Grant {
    pub host: PathBuf,
    pub guest: PathBuf,
    pub access: Access,
    pub file: bool,
    name: String,
    identity: (u64, u64),
}

pub struct Protection {
    pub masked: bool,
    pub directory: bool,
    identity: (u64, u64),
}

pub struct Policy {
    profile: Option<String>,
    pub workspace: Grant,
    extra: Vec<Grant>,
    pub network: Option<crate::network::Rules>,
    pub protections: BTreeMap<PathBuf, Protection>,
    scratch: Vec<String>,
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

fn identity(meta: &fs::Metadata) -> (u64, u64) {
    (meta.dev(), meta.ino())
}

fn expand_home(path: PathBuf) -> io::Result<PathBuf> {
    let Some(rest) = path.as_os_str().as_bytes().strip_prefix(b"~/") else {
        return Ok(path);
    };
    if rest.is_empty() || rest.starts_with(b"/") {
        return Err(invalid("expected a path below ~/"));
    }
    let mut entry = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut result = std::ptr::null_mut();
    let mut buf = vec![0; 65536];
    // SAFETY: getpwuid_r writes into entry and buf. On success its strings
    // remain valid while buf lives; copy the path before dropping it.
    let home = unsafe {
        let code = libc::getpwuid_r(
            libc::getuid(),
            entry.as_mut_ptr(),
            buf.as_mut_ptr(),
            buf.len(),
            &mut result,
        );
        if code != 0 || result.is_null() || (*result).pw_dir.is_null() {
            return Err(invalid("could not resolve account home directory"));
        }
        PathBuf::from(OsStr::from_bytes(
            CStr::from_ptr((*result).pw_dir).to_bytes(),
        ))
    };
    if !home.is_absolute() || home.parent().is_none() {
        return Err(invalid("invalid account home directory"));
    }
    Ok(home.join(OsStr::from_bytes(rest)))
}

impl Protection {
    pub fn verify(&self, meta: &fs::Metadata) -> io::Result<()> {
        if self.identity != identity(meta) || (!self.directory && meta.nlink() != 1) {
            return Err(invalid("workspace exclusion changed during setup"));
        }
        Ok(())
    }
}

// A path mask cannot hide another hard link to the same data. Validate the
// whole excluded tree without following links, including links to other trees.
fn check_tree(root: PathBuf, device: u64) -> io::Result<()> {
    let mut pending = vec![root];
    let mut seen = HashSet::new();
    while let Some(path) = pending.pop() {
        let meta = path.symlink_metadata()?;
        if meta.dev() != device || !seen.insert(meta.ino()) {
            return Err(invalid(format!(
                "mount or alias in workspace exclusion: {path:?}"
            )));
        }
        if meta.is_dir() {
            for child in fs::read_dir(path)? {
                pending.push(child?.path());
            }
        } else if !meta.is_file() || meta.nlink() != 1 {
            return Err(invalid(format!(
                "unsupported file or link in workspace exclusion: {path:?}"
            )));
        }
    }
    Ok(())
}

impl Grant {
    fn new(
        host: PathBuf,
        access: Access,
        name: String,
        mount: &str,
        file: bool,
    ) -> io::Result<Self> {
        let meta = host.symlink_metadata()?;
        if file {
            if !meta.is_file() || meta.nlink() != 1 {
                return Err(invalid(format!(
                    "{name} requires a single-link regular file: {host:?}"
                )));
            }
        } else if !meta.is_dir() || host.parent().is_none() {
            return Err(invalid(format!(
                "{name} must be a non-root directory: {host:?}"
            )));
        }
        let guest = if cfg!(target_os = "linux") {
            PathBuf::from(mount)
        } else {
            host.clone()
        };
        Ok(Self {
            host,
            guest,
            access,
            file,
            name,
            identity: identity(&meta),
        })
    }

    pub fn verify(&self, meta: &fs::Metadata) -> io::Result<()> {
        if self.identity != identity(meta) || (self.file && meta.nlink() != 1) {
            return Err(invalid(format!("{} changed during setup", self.name)));
        }
        Ok(())
    }
}

impl Policy {
    pub fn resolve(
        workspace: &Path,
        config: Option<&Path>,
        profile: Option<&str>,
    ) -> io::Result<Self> {
        let host = workspace.canonicalize()?;
        let config = config.map(Path::canonicalize).transpose()?;
        let Profile {
            filesystem,
            network,
            proxy,
        } = if let Some(path) = &config {
            if !path.is_file() {
                return Err(invalid("config must be a regular file"));
            }
            let parsed: Config = toml::from_str(&fs::read_to_string(path)?)
                .map_err(|e| invalid(format!("invalid config {path:?}: {e}")))?;
            parsed.select(profile)?
        } else if profile.is_some() {
            return Err(invalid("--profile requires --config"));
        } else {
            Profile {
                filesystem: Filesystem {
                    workspace: Access::ReadWrite,
                    read: vec![],
                    write: vec![],
                    read_files: vec![],
                    write_files: vec![],
                    deny: vec![],
                    scratch: vec![],
                },
                network: None,
                proxy: None,
            }
        };
        let mut policy = Self {
            profile: profile.map(str::to_owned),
            workspace: Grant::new(
                host,
                filesystem.workspace,
                "workspace".into(),
                "/workspace",
                false,
            )?,
            extra: vec![],
            network: crate::network::Rules::resolve(network, proxy)?,
            protections: BTreeMap::new(),
            scratch: filesystem.scratch,
        };
        let mut names = HashSet::new();
        for name in &policy.scratch {
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                || !names.insert(name.to_ascii_lowercase())
            {
                return Err(invalid(format!(
                    "invalid or duplicate scratch name: {name:?}"
                )));
            }
        }
        for (kind, paths, access, file) in [
            ("READ", filesystem.read, Access::ReadOnly, false),
            ("WRITE", filesystem.write, Access::ReadWrite, false),
            ("READ_FILE", filesystem.read_files, Access::ReadOnly, true),
            (
                "WRITE_FILE",
                filesystem.write_files,
                Access::ReadWrite,
                true,
            ),
        ] {
            for (i, path) in paths.into_iter().enumerate() {
                let name = format!("TETHER_{kind}_{i}");
                let path = expand_home(path)?;
                if !path.is_absolute() || path.canonicalize()?.as_os_str() != path.as_os_str() {
                    return Err(invalid(format!(
                        "{name} requires a canonical absolute path: {path:?}"
                    )));
                }
                policy.extra.push(Grant::new(
                    path,
                    access,
                    name,
                    &format!("/grants/{kind}_{i}"),
                    file,
                )?);
            }
        }
        if let Some(path) = config {
            policy.check_roots(&path)?;
        }
        for relative in filesystem.deny {
            policy.protect(&relative)?;
        }
        Ok(policy)
    }

    fn protect(&mut self, relative: &Path) -> io::Result<()> {
        if relative
            .as_os_str()
            .as_bytes()
            .split(|b| *b == b'/')
            .any(|part| matches!(part, b"" | b"." | b".."))
        {
            return Err(invalid(format!(
                "expected a workspace-relative path: {relative:?}"
            )));
        }
        let mut prefix = PathBuf::new();
        for component in relative {
            prefix.push(component);
            let masked = prefix == relative;
            if let Some(existing) = self.protections.get(&prefix) {
                if masked || existing.masked {
                    return Err(invalid(format!(
                        "duplicate or nested workspace exclusion: {relative:?}"
                    )));
                }
                continue;
            }
            let path = self.workspace.host.join(&prefix);
            let meta = path.symlink_metadata()?;
            if meta.is_symlink()
                || meta.dev() != self.workspace.identity.0
                || path.canonicalize()?.as_os_str() != path.as_os_str()
                || self
                    .protections
                    .values()
                    .any(|p| p.identity == identity(&meta))
            {
                return Err(invalid(format!(
                    "symlink, mount or alias in workspace exclusion: {relative:?}"
                )));
            }
            if masked {
                // Linux exposes the runtime outside /workspace as independent
                // bind mounts, so a workspace mask cannot cover those aliases.
                #[cfg(target_os = "linux")]
                for root in [
                    "/bin",
                    "/lib",
                    "/lib64",
                    "/usr/bin",
                    "/usr/lib",
                    "/usr/lib64",
                ] {
                    let root = Path::new(root);
                    if root.try_exists()? {
                        let runtime = root.canonicalize()?;
                        if path.starts_with(&runtime) || runtime.starts_with(&path) {
                            return Err(invalid("workspace exclusion overlaps the system runtime"));
                        }
                    }
                }
                if self.network.is_some()
                    && std::env::current_exe()?.canonicalize()?.starts_with(&path)
                {
                    return Err(invalid("workspace exclusion overlaps the broker client"));
                }
                check_tree(path, meta.dev())?;
            }
            self.protections.insert(
                prefix.clone(),
                Protection {
                    masked,
                    directory: meta.is_dir(),
                    identity: identity(&meta),
                },
            );
        }
        Ok(())
    }

    fn check_roots(&self, config: &Path) -> io::Result<()> {
        // Compare directory identities as well as names: aliases can differ in case.
        let mut roots = std::collections::HashMap::new();
        for grant in self.grants() {
            let path = &grant.host;
            if ["/dev", "/proc", "/sys", "/run", "/private/var/run"]
                .iter()
                .any(|root| path.starts_with(root))
                || [
                    "/tmp",
                    "/private/tmp",
                    "/private",
                    "/private/var",
                    "/var",
                    "/home",
                    "/Users",
                ]
                .iter()
                .any(|root| path == Path::new(root))
            {
                return Err(invalid(format!("unsafe grant root: {path:?}")));
            }
            if roots.insert(grant.identity, path).is_some() {
                return Err(invalid(format!("duplicate grant: {path:?}")));
            }
        }
        if roots.contains_key(&identity(&config.metadata()?)) {
            return Err(invalid("config cannot be a granted file"));
        }
        for path in self.grants().map(|g| g.host.as_path()).chain([config]) {
            for parent in path.ancestors().skip(1) {
                if let Some(root) = roots.get(&identity(&parent.metadata()?)) {
                    return Err(invalid(format!("{path:?} is inside grant {root:?}")));
                }
            }
        }
        Ok(())
    }

    pub fn grants(&self) -> impl Iterator<Item = &Grant> {
        std::iter::once(&self.workspace).chain(&self.extra)
    }

    pub fn set_paths(&self, child: &mut Command) {
        child.envs(self.extra.iter().map(|g| (&g.name, &g.guest)));
    }

    pub fn create_scratch(&self, base: &Path, child: &mut Command) -> io::Result<()> {
        if !self.scratch.is_empty() {
            fs::create_dir(base)?;
            for (i, name) in self.scratch.iter().enumerate() {
                let dir = base.join(name);
                fs::create_dir(&dir)?;
                child.env(format!("TETHER_SCRATCH_{i}"), dir);
            }
        }
        Ok(())
    }

    pub fn explain(&self) {
        if let Some(name) = &self.profile {
            println!("profile: {name}");
        }
        println!("backend: {}", std::env::consts::OS);
        if let Some(rules) = &self.network {
            rules.explain();
        } else {
            println!("network: denied");
        }
        println!("system runtime: read-only; /dev/null: read-write");
        println!("environment: system PATH, private writable HOME and TMPDIR; inherited stdio");
        for grant in self.grants() {
            let access = match grant.access {
                Access::ReadOnly => "read-only",
                Access::ReadWrite => "read-write",
            };
            println!(
                "{}: {access} {:?} -> {:?}",
                grant.name, grant.host, grant.guest
            );
        }
        for (relative, protection) in &self.protections {
            if protection.masked {
                println!("workspace deny: {relative:?}");
            }
        }
        for (i, name) in self.scratch.iter().enumerate() {
            println!("TETHER_SCRATCH_{i}: private writable directory {name:?}");
        }
    }
}
