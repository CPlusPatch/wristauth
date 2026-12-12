use std::fs;
use std::io;
use std::path::Path;

use crate::Error;

/// Reads the enrolled SPKI for `user`. `user` must already be a safe file name.
pub fn load_key(keys_dir: &Path, user: &str) -> Result<Option<Vec<u8>>, Error> {
    let path = keys_dir.join(format!("{user}.spki"));

    match fs::read(&path) {
        Ok(spki) => Ok(Some(spki)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(Error::Read(path, err)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("wristauth-key-{}-{name}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();

        dir
    }

    #[test]
    fn missing_key_is_none() {
        let dir = temp_dir("missing");

        assert!(load_key(&dir, "jesse").unwrap().is_none());
    }

    #[test]
    fn reads_key_bytes() {
        let dir = temp_dir("present");
        fs::write(dir.join("jesse.spki"), [1, 2, 3]).unwrap();

        assert_eq!(load_key(&dir, "jesse").unwrap(), Some(vec![1, 2, 3]));
    }

    #[test]
    fn other_io_errors_are_errors() {
        let dir = temp_dir("dir");
        fs::create_dir_all(dir.join("jesse.spki")).unwrap();

        assert!(load_key(&dir, "jesse").is_err());
    }
}
