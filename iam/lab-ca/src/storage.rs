use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

pub(crate) fn write_new_file(path: &Path, contents: &str, mode: u32) -> std::io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)?;

    file.write_all(contents.as_bytes())?;
    Ok(())
}

pub(crate) fn ensure_outside_git_repo(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let parent_path = match path.parent() {
        None => {
            return Err(format!("{} has no parent folder", path.display()).into());
        }
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        Some(_) => Path::new("."),
    };

    let full_path = std::fs::canonicalize(parent_path)?;

    for ancestor in full_path.ancestors() {
        if std::fs::exists(ancestor.join(".git"))? {
            return Err(format!(
                "{} is inside a Git repository {} : unable to write the private key",
                path.display(),
                ancestor.display()
            )
            .into());
        }
    }

    Ok(())
}

pub(crate) fn ensure_new_files(paths: &[&Path]) -> Result<(), Box<dyn std::error::Error>> {
    for path in paths {
        if std::fs::exists(path)? {
            let message = format!(
                "Can't overwrite an existing CA : File {} already exists",
                path.display()
            );
            return Err(message.into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// Returns the permission bits (rwx for owner, group, others) of a file.
    fn permission_bits(path: &Path) -> u32 {
        std::fs::metadata(path)
            .expect("file metadata must be readable")
            .permissions()
            .mode()
            & 0o777
    }

    #[test]
    fn write_new_file_sets_requested_permissions() {
        let dir = tempfile::tempdir().expect("temporary directory must be created");
        let path = dir.path().join("secret.pem");

        write_new_file(&path, "secret", 0o600).expect("a new file must be written");

        assert_eq!(
            permission_bits(&path),
            0o600,
            "only the owner may read or write a private key"
        );
    }

    #[test]
    fn write_new_file_refuses_existing_file_and_keeps_its_content() {
        let dir = tempfile::tempdir().expect("temporary directory must be created");
        let path = dir.path().join("root.key.pem");
        std::fs::write(&path, "original").expect("setup file must be written");

        let err = write_new_file(&path, "replacement", 0o600)
            .expect_err("an existing file must never be overwritten");

        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(
            std::fs::read_to_string(&path).expect("file must still be readable"),
            "original",
            "the original content must be left untouched"
        );
    }

    #[test]
    fn key_inside_git_directory_repository_is_refused() {
        let repo = tempfile::tempdir().expect("temporary directory must be created");
        std::fs::create_dir(repo.path().join(".git")).expect(".git directory must be created");
        std::fs::create_dir(repo.path().join("sub")).expect("subdirectory must be created");
        let key = repo.path().join("sub").join("root.key.pem");

        let err = ensure_outside_git_repo(&key)
            .expect_err("a key inside a Git repository must be refused");

        assert!(
            err.to_string().contains("Git repository"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn key_inside_git_file_repository_is_refused() {
        let repo = tempfile::tempdir().expect("temporary directory must be created");
        // Submodules and worktrees use a plain `.git` FILE pointing to the real repository.
        std::fs::write(repo.path().join(".git"), "gitdir: /somewhere/else")
            .expect(".git file must be written");
        let key = repo.path().join("root.key.pem");

        let err = ensure_outside_git_repo(&key)
            .expect_err("a key inside a gitfile repository must be refused");

        assert!(
            err.to_string().contains("inside a Git repository"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn key_outside_any_repository_is_accepted() {
        // Assumes the system temporary directory is not itself inside a Git repository.
        let dir = tempfile::tempdir().expect("temporary directory must be created");
        let key = dir.path().join("root.key.pem");

        ensure_outside_git_repo(&key).expect("a key outside any repository must be accepted");
    }

    #[test]
    fn symlink_into_a_repository_subdirectory_is_refused() {
        let repo = tempfile::tempdir().expect("temporary directory must be created");
        std::fs::create_dir(repo.path().join(".git")).expect(".git directory must be created");
        std::fs::create_dir(repo.path().join("sub")).expect("subdirectory must be created");

        // The link lives OUTSIDE the repository but points INSIDE it.
        let elsewhere = tempfile::tempdir().expect("temporary directory must be created");
        let link = elsewhere.path().join("shortcut");
        std::os::unix::fs::symlink(repo.path().join("sub"), &link)
            .expect("symbolic link must be created");
        let key = link.join("root.key.pem");

        let err = ensure_outside_git_repo(&key)
            .expect_err("a symlink leading into a repository must be refused");

        assert!(
            err.to_string().contains("inside a Git repository"),
            "unexpected error: {err}"
        );
    }
}
