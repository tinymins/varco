//! Controller identities for the system SSH client. Only the path goes on the clipboard.
use crate::embed::TicketId;
use anyhow::{ensure, Context, Result};
use russh::keys::PrivateKey;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::PathBuf;

#[derive(Clone)]
pub struct Identity {
    pub path: PathBuf,
    pub public_key: String,
}

impl Identity {
    pub fn ssh_option(&self) -> String {
        let path = self.path.to_string_lossy();
        #[cfg(windows)]
        let path = path.replace('\'', "''"); // PowerShell
        #[cfg(unix)]
        let path = path.replace('\'', "'\\''");
        format!("-i '{path}' -o IdentitiesOnly=yes")
    }
}

pub fn install(ticket: &TicketId, private_key: &str) -> Result<Identity> {
    let key = PrivateKey::from_openssh(private_key)?;
    ensure!(!key.is_encrypted(), "控制端私钥需要密码");
    let public_key = key.public_key().to_openssh()?;
    let dir = dirs::data_local_dir()
        .context("无法获取当前用户的数据目录")?
        .join("varco/keys");
    fs::create_dir_all(&dir)?;
    // A stable name across rotations, without disclosing the bearer ticket.
    let path = dir.join(format!("{:x}", Sha256::digest(ticket)));
    let temp = dir.join(crate::core::engine::new_client_id());
    let mut options = fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_WRITE, WRITE_DAC};
        options
            .access_mode(FILE_GENERIC_WRITE | WRITE_DAC)
            .share_mode(0);
    }
    let mut file = options.open(&temp)?;
    // Replace atomically so a concurrent ssh never reads half a key.
    let replace = || -> std::io::Result<()> {
        #[cfg(windows)]
        restrict_to_user(&file)?;
        file.write_all(private_key.as_bytes())?;
        drop(file);
        fs::rename(&temp, &path)
    };
    if let Err(error) = replace() {
        let _ = fs::remove_file(temp);
        return Err(error).context("无法保存控制端私钥");
    }
    Ok(Identity { path, public_key })
}

#[cfg(windows)]
fn restrict_to_user(file: &fs::File) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Security::Authorization::{SetSecurityInfo, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        AddAccessAllowedAce, GetTokenInformation, InitializeAcl, TokenUser, ACL_REVISION,
        DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS;

    // TOKEN_USER plus one SID (up to 68 bytes), and a single-ACE ACL.
    let mut user = [0usize; 32];
    let mut acl = [0u32; 32];
    let mut n = 0;
    let dacl = acl.as_mut_ptr().cast();
    // SAFETY: GetCurrentProcessToken() is the Win32 pseudo-handle -4. Both
    // aligned buffers remain live through SetSecurityInfo, as does the file.
    unsafe {
        if GetTokenInformation(
            -4isize as _,
            TokenUser,
            user.as_mut_ptr().cast(),
            size_of_val(&user) as u32,
            &mut n,
        ) == 0
            || InitializeAcl(dacl, size_of_val(&acl) as u32, ACL_REVISION) == 0
            || AddAccessAllowedAce(
                dacl,
                ACL_REVISION,
                FILE_ALL_ACCESS,
                (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid,
            ) == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        let error = SetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            dacl,
            null(),
        );
        if error != 0 {
            return Err(std::io::Error::from_raw_os_error(error as i32));
        }
    }
    Ok(())
}
