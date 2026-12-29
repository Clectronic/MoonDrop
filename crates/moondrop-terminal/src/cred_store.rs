//! Explicit opt-in only. The caller supplies an application-private local directory.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    ffi::OsStr,
    fs::{self, File},
    io::{self, Read, Write},
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
};
use windows::{
    Win32::{
        Foundation::{GENERIC_READ, GENERIC_WRITE, HANDLE, HLOCAL, LocalFree},
        Security::{Authorization::*, Cryptography::*, *},
        Storage::FileSystem::*,
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    },
    core::{PCWSTR, PWSTR},
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}
fn wide(s: &OsStr) -> io::Result<Vec<u16>> {
    let mut v: Vec<_> = s.encode_wide().collect();
    if v.contains(&0) {
        return Err(denied());
    }
    v.push(0);
    Ok(v)
}
struct Local(*mut std::ffi::c_void);
impl Drop for Local {
    fn drop(&mut self) {
        unsafe {
            let _ = LocalFree(Some(HLOCAL(self.0)));
        }
    }
}

pub(crate) struct Identity {
    pub sid: String,
    pub session: u32,
    pub elevated: bool,
    pub integrity: u32,
}
/// Query the primary process token because CreateProcessW uses it even on an
/// impersonating thread. Buffers are pointer-aligned and own all embedded SIDs.
pub(crate) fn identity() -> io::Result<Identity> {
    unsafe {
        stage("identity")?;
        let mut raw = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw)?;
        let _token = OwnedHandle::from_raw_handle(raw.0);
        let info = |class| -> io::Result<Vec<usize>> {
            let mut n = 0;
            let _ = GetTokenInformation(raw, class, None, 0, &mut n);
            if n == 0 {
                return Err(denied());
            }
            let mut buf = vec![0usize; (n as usize).div_ceil(size_of::<usize>())];
            GetTokenInformation(raw, class, Some(buf.as_mut_ptr().cast()), n, &mut n)?;
            Ok(buf)
        };
        let user = info(TokenUser)?;
        let mut p = PWSTR::null();
        ConvertSidToStringSidW((*user.as_ptr().cast::<TOKEN_USER>()).User.Sid, &mut p)?;
        let _local = Local(p.0.cast());
        let sid = p.to_string().map_err(|_| denied())?;
        let il = info(TokenIntegrityLevel)?;
        let label = (*il.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid;
        let count = *GetSidSubAuthorityCount(label);
        if count == 0 {
            return Err(denied());
        }
        Ok(Identity {
            sid,
            session: info(TokenSessionId)?[0] as u32,
            elevated: info(TokenElevation)?[0] != 0,
            integrity: *GetSidSubAuthority(label, u32::from(count) - 1),
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AuthMode {
    Password,
    PrivateKey,
}
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub enum Credential {
    Password {
        username: String,
        password: String,
    },
    /// Only provide a passphrase when the user separately opted in to saving it.
    PrivateKey {
        username: String,
        path: String,
        passphrase: Option<String>,
    },
}
impl Credential {
    fn mode(&self) -> AuthMode {
        match self {
            Self::Password { .. } => AuthMode::Password,
            Self::PrivateKey { .. } => AuthMode::PrivateKey,
        }
    }
}
const MAX_FILE: u64 = 128 * 1024;
fn crypt(input: &[u8], entropy: &[u8], protect: bool) -> io::Result<Zeroizing<Vec<u8>>> {
    if input.is_empty() || input.len() > MAX_FILE as usize {
        return Err(denied());
    }
    fn blob(s: &[u8]) -> CRYPT_INTEGER_BLOB {
        CRYPT_INTEGER_BLOB {
            cbData: s.len() as u32,
            pbData: s.as_ptr().cast_mut(),
        }
    }
    let mut out = CRYPT_INTEGER_BLOB::default();
    // DPAPI does not mutate input or entropy. Wipe its LocalAlloc buffer before free.
    unsafe {
        stage(if protect { "protect" } else { "unprotect" })?;
        if protect {
            CryptProtectData(
                &blob(input),
                PCWSTR::null(),
                Some(&blob(entropy)),
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )?;
        } else {
            CryptUnprotectData(
                &blob(input),
                None,
                Some(&blob(entropy)),
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )?;
        }
        if out.pbData.is_null() {
            return Err(denied());
        }
        let _mem = Local(out.pbData.cast());
        let bytes = std::slice::from_raw_parts_mut(out.pbData, out.cbData as usize);
        let result = Zeroizing::new(bytes.to_vec());
        bytes.zeroize();
        Ok(result)
    }
}
fn dacl(sid: &str) -> String {
    format!("D:P(A;;FA;;;{sid})")
}
fn check_file(file: &File, sid: &str) -> io::Result<()> {
    unsafe {
        stage("acl")?;
        let h = HANDLE(file.as_raw_handle());
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        GetFileInformationByHandle(h, &mut info)?;
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 || info.nNumberOfLinks != 1 {
            return Err(denied());
        }
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let mut owner = PSID::default();
        GetSecurityInfo(
            h,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            Some(&mut sd),
        )
        .ok()?;
        let _sd = Local(sd.0);
        let mut name = PWSTR::null();
        ConvertSidToStringSidW(owner, &mut name)?;
        let _owner = Local(name.0.cast());
        let mut s = PWSTR::null();
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut s,
            None,
        )?;
        let _s = Local(s.0.cast());
        if name.to_string().ok().as_deref() != Some(sid) || s.to_string().ok() != Some(dacl(sid)) {
            return Err(denied());
        }
        Ok(())
    }
}
fn write_atomic(path: &Path, sid: &str, data: &[u8]) -> io::Result<()> {
    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(|_| denied())?;
    let tmp = path.with_extension(format!("{:032x}.tmp", u128::from_le_bytes(random)));
    let from = wide(tmp.as_os_str())?;
    let to = wide(path.as_os_str())?;
    stage("security")?;
    let security = wide(OsStr::new(&dacl(sid)))?;
    let mut file = unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(security.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )?;
        let _mem = Local(sd.0);
        let attrs = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: false.into(),
        };
        stage("create")?;
        let h = CreateFileW(
            PCWSTR(from.as_ptr()),
            GENERIC_READ.0 | GENERIC_WRITE.0,
            FILE_SHARE_NONE,
            Some(&attrs),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )?;
        File::from_raw_handle(h.0)
    };
    let result = (move || -> io::Result<()> {
        check_file(&file, sid)?;
        stage("write")?;
        file.write_all(data)?;
        stage("sync")?;
        file.sync_all()?;
        drop(file);
        stage("replace")?;
        unsafe {
            MoveFileExW(
                PCWSTR(from.as_ptr()),
                PCWSTR(to.as_ptr()),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )?
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CredError {
    #[error("credential store unavailable in Session 0")]
    SessionZero,
    #[error("credential store unavailable for service account {0}")]
    ServiceAccount(String),
    #[error("invalid user SID for credential store")]
    InvalidSid,
}

impl From<CredError> for io::Error {
    fn from(err: CredError) -> Self {
        io::Error::new(io::ErrorKind::PermissionDenied, err)
    }
}

/// Enforce that DPAPI credentials and host-key pins are only accessed from an
/// interactive user session (never Session 0 and never a built-in service SID).
pub fn validate_user_context(session: u32, sid: &str) -> Result<(), CredError> {
    if session == 0 {
        return Err(CredError::SessionZero);
    }
    let trimmed = sid.trim();
    if trimmed.is_empty() {
        return Err(CredError::InvalidSid);
    }
    if trimmed.eq_ignore_ascii_case("S-1-5-18")
        || trimmed.eq_ignore_ascii_case("S-1-5-19")
        || trimmed.eq_ignore_ascii_case("S-1-5-20")
    {
        return Err(CredError::ServiceAccount(trimmed.to_owned()));
    }
    Ok(())
}

pub struct CredentialStore {
    root: PathBuf,
    sid: String,
}
impl CredentialStore {
    pub fn new(root: &Path) -> io::Result<Self> {
        if !root.is_absolute() {
            return Err(denied());
        }
        let id = identity()?;
        validate_user_context(id.session, &id.sid)?;
        fs::create_dir_all(root)?;
        Ok(Self {
            root: root.to_owned(),
            sid: id.sid,
        })
    }
    fn verify_current_identity(&self) -> io::Result<()> {
        let id = identity()?;
        validate_user_context(id.session, &id.sid)?;
        if id.sid != self.sid {
            return Err(denied());
        }
        Ok(())
    }
    fn record(&self, device: &str, port: u16, mode: AuthMode) -> io::Result<(PathBuf, [u8; 32])> {
        if port == 0 || device.trim().is_empty() {
            return Err(denied());
        }
        self.verify_current_identity()?;
        let hash = Sha256::digest(serde_json::to_vec(&(
            "moon-ssh-v1",
            &self.sid,
            device,
            port,
            mode as u8,
        ))?);
        Ok((self.root.join(format!("{hash:x}.dpapi")), hash.into()))
    }
    pub fn save(&self, device: &str, port: u16, c: &Credential) -> io::Result<()> {
        let (path, key) = self.record(device, port, c.mode())?;
        let bytes = Zeroizing::new(serde_json::to_vec(c)?);
        if bytes.len() > 65536 {
            return Err(denied());
        }
        write_atomic(&path, &self.sid, &crypt(&bytes, &key, true)?)
    }
    pub fn load(&self, device: &str, port: u16, mode: AuthMode) -> Option<Credential> {
        let (path, key) = self.record(device, port, mode).ok()?;
        let plain = self.read_encrypted(&path, &key).ok()?;
        stage("deserialize").ok()?;
        let c: Credential = serde_json::from_slice(&plain).ok()?;
        (c.mode() == mode).then_some(c)
    }
    fn read_encrypted(&self, path: &Path, key: &[u8; 32]) -> io::Result<Zeroizing<Vec<u8>>> {
        let name = wide(path.as_os_str())?;
        stage("open")?;
        let file = unsafe {
            let h = CreateFileW(
                PCWSTR(name.as_ptr()),
                GENERIC_READ.0,
                FILE_SHARE_READ,
                None,
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,
                None,
            )?;
            File::from_raw_handle(h.0)
        };
        check_file(&file, &self.sid)?;
        let mut bytes = Zeroizing::new(Vec::new());
        stage("read")?;
        file.take(MAX_FILE + 1).read_to_end(&mut bytes)?;
        crypt(&bytes, key, false)
    }
    fn pin_location(&self) -> io::Result<(PathBuf, [u8; 32])> {
        self.verify_current_identity()?;
        let digest = Sha256::digest(format!("moon-ssh-hostkeys-v1/{}", self.sid));
        Ok((self.root.join(format!("{digest:x}.pins")), digest.into()))
    }
    pub(crate) fn read_pins(&self) -> io::Result<Vec<crate::ssh::StoredPin>> {
        let (path, key) = self.pin_location()?;
        if !path.try_exists()? {
            return Ok(Vec::new());
        }
        let data = self.read_encrypted(&path, &key)?;
        serde_json::from_slice(&data).map_err(|_| denied())
    }
    pub(crate) fn write_pins(&self, pins: &[&crate::ssh::StoredPin]) -> io::Result<()> {
        let (path, key) = self.pin_location()?;
        let bytes = Zeroizing::new(serde_json::to_vec(pins)?);
        if bytes.len() > MAX_FILE as usize - 4096 {
            return Err(denied());
        }
        write_atomic(&path, &self.sid, &crypt(&bytes, &key, true)?)
    }
    pub fn forget(&self, device: &str, port: u16, mode: AuthMode) -> io::Result<()> {
        let (path, _) = self.record(device, port, mode)?;
        match fs::remove_file(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            other => other,
        }
    }
}

impl crate::ssh::SshCredentialProvider for CredentialStore {
    fn credential(
        &self,
        identity: &crate::ssh::HostKeyIdentity,
        user: &str,
        kind: crate::ssh::CredentialKind,
    ) -> Result<crate::ssh::SshCredential, crate::ssh::Error> {
        use crate::ssh::{CredentialKind, Error, HostKeyIdentity, SshCredential};
        identity.validate()?;
        if user.trim().is_empty() {
            return Err(Error::Authentication);
        }
        let (name, port) = match identity {
            HostKeyIdentity::MoonDropDevice {
                device_id,
                ssh_port,
            } => (device_id.clone(), *ssh_port),
            HostKeyIdentity::DirectHost {
                canonical_host,
                ssh_port,
            } => (format!("host:{canonical_host}"), *ssh_port),
        };
        let mode = match kind {
            CredentialKind::Password => AuthMode::Password,
            CredentialKind::PrivateKey => AuthMode::PrivateKey,
        };
        let mut saved = self.load(&name, port, mode).ok_or(Error::Store)?;
        match &mut saved {
            Credential::Password { username, password } if username == user => Ok(
                SshCredential::Password(Zeroizing::new(std::mem::take(password))),
            ),
            Credential::PrivateKey {
                username,
                path,
                passphrase,
            } if username == user => Ok(SshCredential::PrivateKey {
                bytes: crate::ssh::read_private_key(Path::new(path))?,
                passphrase: passphrase.take().map(Zeroizing::new),
            }),
            _ => Err(Error::Authentication),
        }
    }
}

#[cfg(test)]
thread_local! {static FAILURE:std::cell::Cell<&'static str>=const{std::cell::Cell::new("")};}
#[inline]
fn stage(_name: &str) -> io::Result<()> {
    #[cfg(test)]
    if FAILURE.get() == _name {
        return Err(denied());
    }
    Ok(())
}

#[cfg(test)]
mod u_t04 {
    use super::*;
    fn credential(secret: &str) -> Credential {
        Credential::Password {
            username: "local".into(),
            password: secret.into(),
        }
    }
    #[test]
    fn sid_entropy_and_ciphertext_isolation() {
        let d = tempfile::tempdir().unwrap();
        let mut store = CredentialStore::new(d.path()).unwrap();
        let mode = AuthMode::Password;
        store.save("d", 22, &credential("synthetic")).unwrap();
        let (file, entropy) = store.record("d", 22, mode).unwrap();
        let cipher = fs::read(file).unwrap();
        assert!(crypt(&cipher, &entropy, false).is_ok());
        assert!(crypt(&cipher, &[0; 32], false).is_err());
        store.sid = "S-1-5-21-999".into();
        assert!(store.load("d", 22, mode).is_none());
        assert!(store.save("d", 22, &credential("other")).is_err());
        assert!(store.forget("d", 22, mode).is_err())
    }
    #[test]
    fn save_failure_preserves_previous_record() {
        let d = tempfile::tempdir().unwrap();
        let db = CredentialStore::new(d.path()).unwrap();
        db.save("d", 22, &credential("original")).unwrap();
        for step in [
            "identity", "protect", "security", "create", "acl", "write", "sync", "replace",
        ] {
            FAILURE.set(step);
            assert!(db.save("d", 22, &credential("new")).is_err(), "{step}");
            FAILURE.set("");
            assert!(
                matches!(db.load("d",22,AuthMode::Password),Some(Credential::Password{ref password,..}) if password=="original")
            );
            assert_eq!(d.path().read_dir().unwrap().count(), 1)
        }
    }
    #[test]
    fn read_faults_disable_autofill() {
        let d = tempfile::tempdir().unwrap();
        let db = CredentialStore::new(d.path()).unwrap();
        db.save(
            "d",
            22,
            &Credential::PrivateKey {
                username: "u".into(),
                path: "selected".into(),
                passphrase: None,
            },
        )
        .unwrap();
        let mode = AuthMode::PrivateKey;
        for step in [
            "identity",
            "open",
            "acl",
            "read",
            "unprotect",
            "deserialize",
        ] {
            FAILURE.set(step);
            assert!(db.load("d", 22, mode).is_none(), "{step}");
            FAILURE.set("")
        }
        assert!(matches!(
            db.load("d", 22, mode),
            Some(Credential::PrivateKey {
                passphrase: None,
                ..
            })
        ));
        db.forget("d", 22, mode).unwrap();
        db.forget("d", 22, mode).unwrap()
    }
    #[test]
    fn validate_user_context_rejects_session_zero_and_service_sids() {
        let user_sid = "S-1-5-21-2314513126-2420624543-3534327275-1001";
        assert_eq!(
            validate_user_context(0, user_sid),
            Err(CredError::SessionZero)
        );
        assert_eq!(
            validate_user_context(0, "S-1-5-18"),
            Err(CredError::SessionZero)
        );
        for service_sid in ["S-1-5-18", "S-1-5-19", "S-1-5-20", "s-1-5-18"] {
            assert_eq!(
                validate_user_context(1, service_sid),
                Err(CredError::ServiceAccount(service_sid.to_owned())),
                "{service_sid}"
            );
        }
        assert_eq!(validate_user_context(1, ""), Err(CredError::InvalidSid));
        assert_eq!(validate_user_context(1, "   "), Err(CredError::InvalidSid));
        assert_eq!(validate_user_context(1, user_sid), Ok(()));
        assert_eq!(validate_user_context(2, user_sid), Ok(()));
        assert_eq!(
            io::Error::from(CredError::SessionZero).kind(),
            io::ErrorKind::PermissionDenied
        );
    }
}
