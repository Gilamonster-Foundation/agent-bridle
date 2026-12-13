//! Exclusively owned fixture directory on the filesystem under test.
#[cfg(unix)]
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

pub struct ResourceDir(pub PathBuf);

impl ResourceDir {
    pub fn new_in(parent: &Path) -> Self {
        let parent = parent.canonicalize().expect("test directory parent");
        let base = parent.join(format!("agent-bridle-resource-{}", std::process::id()));
        let mut candidate = base.clone();
        for suffix in 1_u64.. {
            #[cfg(unix)]
            let result = std::fs::DirBuilder::new().mode(0o700).create(&candidate);
            #[cfg(not(unix))]
            let result = std::fs::create_dir(&candidate);
            match result {
                Ok(()) => return Self(candidate),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    candidate = base.with_extension(suffix.to_string());
                }
                Err(error) => panic!("create private test directory: {error}"),
            }
        }
        unreachable!("exhausted test directory names")
    }
}
impl Drop for ResourceDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
