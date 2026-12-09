//! Local key inventory and key generation.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use ssh_key::rand_core::OsRng;
use ssh_key::{Algorithm, EcdsaCurve, HashAlg, LineEnding, PrivateKey, PublicKey};

use crate::{randomart, ssh_config, Error, Result};

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum KeyAlgo {
    Ed25519,
    EcdsaP256,
    Rsa4096,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct KeyInfo {
    /// File name of the private key, e.g. `id_ed25519`.
    pub id: String,
    pub path: String,
    pub algorithm: String,
    pub bits: u32,
    pub fingerprint: String,
    pub comment: String,
    /// `YYYY-MM-DD`, from the file's creation (or modification) time.
    pub created: Option<String>,
    pub age_days: Option<u64>,
    pub is_default: bool,
    /// `None` when the private key is not in OpenSSH format (e.g. legacy PEM) or is a hardware handle.
    pub encrypted: Option<bool>,
    pub randomart: String,
    /// The full `authorized_keys` line for this key.
    pub public_key: String,
}

impl KeyInfo {
    /// The base64 key blob, the part of an authorized_keys line that identifies the key.
    pub fn blob(&self) -> &str {
        self.public_key.split_whitespace().nth(1).unwrap_or_default()
    }
}

/// Lists every key pair in `dir` that has a readable `.pub` next to it.
pub fn scan(dir: &Path) -> Result<Vec<KeyInfo>> {
    let default = default_identity(dir);
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(Error::io(dir, e)),
    };
    let mut keys = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("pub") {
            continue;
        }
        let private = path.with_extension("");
        if !private.exists() {
            continue;
        }
        if let Ok(info) = describe(&private, default.as_deref()) {
            keys.push(info);
        }
    }
    keys.sort_by(|a, b| b.is_default.cmp(&a.is_default).then(a.id.cmp(&b.id)));
    Ok(keys)
}

/// Reads one key pair given the path of its private key.
pub fn describe(private: &Path, default: Option<&Path>) -> Result<KeyInfo> {
    let pub_path = private.with_extension("pub");
    let pub_text = fs::read_to_string(&pub_path).map_err(|e| Error::io(&pub_path, e))?;
    let public = PublicKey::from_openssh(pub_text.trim())?;
    let encrypted = fs::read_to_string(private)
        .ok()
        .and_then(|s| PrivateKey::from_openssh(&s).ok())
        .map(|k| k.is_encrypted());
    let meta = fs::metadata(private).map_err(|e| Error::io(private, e))?;
    let born = meta.created().or_else(|_| meta.modified()).ok();
    Ok(build_info(private, &public, encrypted, born, default))
}

fn build_info(
    private: &Path,
    public: &PublicKey,
    encrypted: Option<bool>,
    born: Option<SystemTime>,
    default: Option<&Path>,
) -> KeyInfo {
    let (algorithm, bits) = algo_and_bits(public);
    let fp = public.fingerprint(HashAlg::Sha256);
    let age_secs = born.and_then(|t| SystemTime::now().duration_since(t).ok()).map(|d| d.as_secs());
    let created = born
        .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map(|d| ymd((d.as_secs() / 86_400) as i64));
    KeyInfo {
        id: private.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default(),
        path: private.to_string_lossy().into_owned(),
        randomart: randomart::render(fp.as_bytes(), &format!("{algorithm} {bits}"), "SHA256"),
        algorithm,
        bits,
        fingerprint: fp.to_string(),
        comment: public.comment().to_string(),
        created,
        age_days: age_secs.map(|s| s / 86_400),
        is_default: default.is_some_and(|d| d == private),
        encrypted,
        public_key: public.to_openssh().unwrap_or_default(),
    }
}

fn algo_and_bits(public: &PublicKey) -> (String, u32) {
    match public.algorithm() {
        Algorithm::Ed25519 => ("ED25519".into(), 256),
        Algorithm::SkEd25519 => ("ED25519-SK".into(), 256),
        Algorithm::Ecdsa { curve } => ("ECDSA".into(), curve_bits(curve)),
        Algorithm::SkEcdsaSha2NistP256 => ("ECDSA-SK".into(), 256),
        Algorithm::Rsa { .. } => {
            let bits = public
                .key_data()
                .rsa()
                .and_then(|k| k.n.as_positive_bytes())
                .map(|b| (b.len() * 8) as u32)
                .unwrap_or(0);
            ("RSA".into(), bits)
        }
        other => (other.as_str().to_uppercase(), 0),
    }
}

fn curve_bits(curve: EcdsaCurve) -> u32 {
    match curve {
        EcdsaCurve::NistP256 => 256,
        EcdsaCurve::NistP384 => 384,
        EcdsaCurve::NistP521 => 521,
    }
}

/// The identity `~/.ssh/config` uses for every host, falling back to OpenSSH's own default order.
pub fn default_identity(ssh_dir: &Path) -> Option<PathBuf> {
    let config = fs::read_to_string(ssh_dir.join("config")).unwrap_or_default();
    if let Some(p) = ssh_config::default_identity_file(&config) {
        return Some(expand_tilde(&p));
    }
    ["id_ed25519", "id_ecdsa", "id_rsa"]
        .iter()
        .map(|n| ssh_dir.join(n))
        .find(|p| p.exists())
}

pub fn expand_tilde(p: &str) -> PathBuf {
    match p.strip_prefix("~/") {
        Some(rest) => dirs::home_dir().unwrap_or_default().join(rest),
        None => PathBuf::from(p),
    }
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct GenerateRequest {
    pub name: String,
    pub algorithm: KeyAlgo,
    pub comment: String,
    pub passphrase: Option<String>,
}

/// Generates a new key pair in `dir`. Never overwrites an existing file.
pub fn generate(dir: &Path, req: &GenerateRequest) -> Result<KeyInfo> {
    validate_name(&req.name)?;
    let private_path = dir.join(&req.name);
    let pub_path = dir.join(format!("{}.pub", req.name));
    if private_path.exists() || pub_path.exists() {
        return Err(Error::Config(format!("{} already exists; pick another name", private_path.display())));
    }
    let algorithm = match req.algorithm {
        KeyAlgo::Ed25519 => Algorithm::Ed25519,
        KeyAlgo::EcdsaP256 => Algorithm::Ecdsa { curve: EcdsaCurve::NistP256 },
        KeyAlgo::Rsa4096 => Algorithm::Rsa { hash: None },
    };
    let mut key = PrivateKey::random(&mut OsRng, algorithm)?;
    key.set_comment(req.comment.as_str());
    let public = key.public_key().clone();
    let to_write = match req.passphrase.as_deref().filter(|p| !p.is_empty()) {
        Some(pass) => key.encrypt(&mut OsRng, pass)?,
        None => key,
    };

    fs::create_dir_all(dir).map_err(|e| Error::io(dir, e))?;
    let pem = to_write.to_openssh(LineEnding::LF)?;
    write_private(&private_path, pem.as_bytes())?;
    fs::write(&pub_path, format!("{}\n", public.to_openssh()?)).map_err(|e| Error::io(&pub_path, e))?;

    let default = default_identity(dir);
    Ok(build_info(
        &private_path,
        &public,
        Some(to_write.is_encrypted()),
        Some(SystemTime::now()),
        default.as_deref(),
    ))
}

fn validate_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && !name.ends_with(".pub")
        && name.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
        && !name.starts_with('.');
    if ok {
        Ok(())
    } else {
        Err(Error::Config(format!("invalid key file name {name:?}")))
    }
}

#[cfg(unix)]
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| Error::io(path, e))?;
    f.write_all(bytes).map_err(|e| Error::io(path, e))
}

#[cfg(not(unix))]
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    fs::write(path, bytes).map_err(|e| Error::io(path, e))
}

/// Days since 1970-01-01 to `YYYY-MM-DD` (proleptic Gregorian).
fn ymd(days: i64) -> String {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(name: &str, algorithm: KeyAlgo, pass: Option<&str>) -> GenerateRequest {
        GenerateRequest {
            name: name.into(),
            algorithm,
            comment: "rotator:test".into(),
            passphrase: pass.map(Into::into),
        }
    }

    #[test]
    fn generates_and_scans_ed25519() {
        let dir = tempfile::tempdir().unwrap();
        let info = generate(dir.path(), &req("id_test", KeyAlgo::Ed25519, None)).unwrap();
        assert_eq!(info.algorithm, "ED25519");
        assert_eq!(info.bits, 256);
        assert!(info.fingerprint.starts_with("SHA256:"));
        assert!(info.public_key.starts_with("ssh-ed25519 "));
        assert!(info.public_key.ends_with("rotator:test"));
        assert_eq!(info.encrypted, Some(false));

        let scanned = scan(dir.path()).unwrap();
        assert_eq!(scanned.len(), 1);
        assert_eq!(scanned[0].fingerprint, info.fingerprint);
        assert_eq!(scanned[0].created.as_deref().map(str::len), Some(10));
    }

    #[cfg(unix)]
    #[test]
    fn private_key_is_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let info = generate(dir.path(), &req("k", KeyAlgo::Ed25519, None)).unwrap();
        let mode = fs::metadata(&info.path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn encrypts_with_passphrase() {
        let dir = tempfile::tempdir().unwrap();
        let info = generate(dir.path(), &req("enc", KeyAlgo::EcdsaP256, Some("correct horse"))).unwrap();
        assert_eq!(info.encrypted, Some(true));
        assert_eq!(info.algorithm, "ECDSA");
        let text = fs::read_to_string(&info.path).unwrap();
        let k = PrivateKey::from_openssh(&text).unwrap();
        assert!(k.decrypt("correct horse").is_ok());
    }

    #[test]
    fn refuses_to_overwrite_and_bad_names() {
        let dir = tempfile::tempdir().unwrap();
        generate(dir.path(), &req("dup", KeyAlgo::Ed25519, None)).unwrap();
        assert!(generate(dir.path(), &req("dup", KeyAlgo::Ed25519, None)).is_err());
        assert!(generate(dir.path(), &req("../evil", KeyAlgo::Ed25519, None)).is_err());
        assert!(generate(dir.path(), &req("x.pub", KeyAlgo::Ed25519, None)).is_err());
    }

    #[test]
    fn default_identity_prefers_config() {
        let dir = tempfile::tempdir().unwrap();
        generate(dir.path(), &req("id_ed25519", KeyAlgo::Ed25519, None)).unwrap();
        let other = generate(dir.path(), &req("work", KeyAlgo::Ed25519, None)).unwrap();
        assert_eq!(default_identity(dir.path()), Some(dir.path().join("id_ed25519")));
        fs::write(dir.path().join("config"), format!("Host *\n  IdentityFile {}\n", other.path)).unwrap();
        assert_eq!(default_identity(dir.path()), Some(PathBuf::from(&other.path)));
    }

    #[test]
    fn ymd_known_dates() {
        assert_eq!(ymd(0), "1970-01-01");
        assert_eq!(ymd(20_431), "2025-12-09");
        assert_eq!(ymd(11_016), "2000-02-29");
    }
}
