//! Both ends of the production control pipe prove who the
//! other end is before any frame is exchanged.
//!
//! Identity = (process id, user SID, session id, integrity RID, image path). The peer process id
//! is observed twice around the identity read; both observations and the identity must agree.
//! Then the policy requires: distinct positive process ids, the same user (SID compared
//! OrdinalIgnoreCase), the same non-negative session, a High-integrity service and a
//! Medium-or-higher client, and executables at the packaged paths. Every refusal is an
//! `UnauthorizedAccessException` whose message starts `APFS Access pipe authentication failed. `.
//!
//! Paths are normalized with `Path.GetFullPath` (GetFullPathNameW, short-name expansion), then
//! `\\?\UNC\` becomes `\\` and `\\?\` is stripped; every comparison is OrdinalIgnoreCase.
//!
//! The app runs elevated as the same user in the same interactive session as the CLI. A
//! LocalSystem session-0 service would need an explicit user/session binding contract; relaxing
//! these checks would reintroduce cross-user control.
//!
//! Fusion cut: private Fusion pipe instances do not exist in this build, so only the production
//! pipe name requires authentication.

use crate::constants::PIPE_NAME;
use crate::text::eq_ic;
use apfs_model::error::{Error, Result};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PipeEndpointProcessIdentity {
    pub process_id: i32,
    pub user_sid: String,
    pub session_id: i32,
    pub integrity_rid: i32,
    pub image_path: String,
}

/// `PipeIntegrityLevels`.
pub mod integrity {
    pub const MEDIUM: i32 = 0x2000;
    pub const HIGH: i32 = 0x3000;
}

/// The app owns the drives and serves the pipe; the command line is its only client.
const APP_EXECUTABLE_NAME: &str = "ApfsAccess.Tray.exe";
const CLI_EXECUTABLE_NAME: &str = "ApfsAccess.Cli.exe";

/// `NamedPipeEndpointAuthentication.IsRequired`: the production pipe name, any casing.
pub fn is_required(pipe_name: &str) -> bool {
    eq_ic(pipe_name, PIPE_NAME)
}

fn rejected(message: &str) -> Error {
    Error::UnauthorizedAccess(format!("APFS Access pipe authentication failed. {message}"))
}

/// `ValidateClientForService(service, client)`: the service checks a connecting client.
pub fn validate_client_for_service(service: &PipeEndpointProcessIdentity, client: &PipeEndpointProcessIdentity) -> Result<()> {
    validate_common(service, client)?;
    validate_image_name(&service.image_path, &[APP_EXECUTABLE_NAME], "service")?;
    validate_minimum_integrity(service, integrity::HIGH, "service")?;
    validate_minimum_integrity(client, integrity::MEDIUM, "control client")?;
    let allowed = cli_paths(&service.image_path)?;
    validate_allowed_path(&client.image_path, &allowed, "control client")
}

/// `ValidateServiceForClient(client, service)`: the command line check the pipe server.
pub fn validate_service_for_client(client: &PipeEndpointProcessIdentity, service: &PipeEndpointProcessIdentity) -> Result<()> {
    validate_common(client, service)?;
    validate_image_name(&client.image_path, &[CLI_EXECUTABLE_NAME], "control client")?;
    validate_minimum_integrity(client, integrity::MEDIUM, "control client")?;
    validate_minimum_integrity(service, integrity::HIGH, "service")?;
    let allowed = app_paths(&client.image_path)?;
    validate_allowed_path(&service.image_path, &allowed, "service")
}

fn validate_common(local: &PipeEndpointProcessIdentity, peer: &PipeEndpointProcessIdentity) -> Result<()> {
    if local.process_id <= 0 || peer.process_id <= 0 || local.process_id == peer.process_id {
        return Err(rejected("The pipe endpoint process identity is invalid."));
    }
    if apfs_model::net::is_null_or_white_space(Some(&local.user_sid)) || !eq_ic(&local.user_sid, &peer.user_sid) {
        return Err(rejected("The pipe endpoint belongs to a different Windows user."));
    }
    if local.session_id < 0 || local.session_id != peer.session_id {
        return Err(rejected("The pipe endpoint belongs to a different Windows session."));
    }
    Ok(())
}

fn validate_minimum_integrity(identity: &PipeEndpointProcessIdentity, minimum: i32, endpoint_name: &str) -> Result<()> {
    if identity.integrity_rid < minimum {
        return Err(rejected(&format!("The {endpoint_name} has insufficient Windows integrity.")));
    }
    Ok(())
}

fn validate_image_name(image_path: &str, expected: &[&str], endpoint_name: &str) -> Result<()> {
    let normalized = normalize_path(image_path)?;
    let actual = file_name(&normalized);
    if !expected.iter().any(|name| eq_ic(name, actual)) {
        return Err(rejected(&format!("The {endpoint_name} executable identity is not allowed.")));
    }
    Ok(())
}

fn validate_allowed_path(image_path: &str, allowed: &[String], endpoint_name: &str) -> Result<()> {
    let normalized = normalize_path(image_path)?;
    if !allowed.iter().any(|path| eq_ic(path, &normalized)) {
        return Err(rejected(&format!("The {endpoint_name} executable path is not part of this package.")));
    }
    Ok(())
}

/// Where the app of the package can be, seen from the command line program at `cli_path`.
pub fn app_paths(cli_path: &str) -> Result<Vec<String>> {
    let folder = folder_of(cli_path)?;
    let package = directory_name(&folder).filter(|_| eq_ic(file_name(&folder), "cli"));
    let mut folders = vec![folder.clone(), combine(&folder, "tray")];
    folders.extend(package.map(|root| combine(&root, "tray")));
    in_folders(&folders, APP_EXECUTABLE_NAME)
}

/// Where the command line program of the package can be, seen from the app at `app_path`.
fn cli_paths(app_path: &str) -> Result<Vec<String>> {
    let folder = folder_of(app_path)?;
    let package = directory_name(&folder).filter(|_| eq_ic(file_name(&folder), "tray"));
    let mut folders = vec![folder];
    folders.extend(package.into_iter().flat_map(|root| [combine(&root, "cli"), root]));
    in_folders(&folders, CLI_EXECUTABLE_NAME)
}

fn folder_of(image_path: &str) -> Result<String> {
    directory_name(&normalize_path(image_path)?).ok_or_else(|| rejected("The executable path has no package directory."))
}

fn in_folders(folders: &[String], name: &str) -> Result<Vec<String>> {
    folders.iter().map(|folder| normalize_path(&combine(folder, name))).collect()
}

pub fn normalize_path(path: &str) -> Result<String> {
    if apfs_model::net::is_null_or_white_space(Some(path)) {
        return Err(rejected("The pipe endpoint executable path is missing."));
    }
    let normalized = get_full_path(path)?;
    if crate::text::starts_with_ignore_case(&normalized, r"\\?\UNC\") {
        return Ok(format!(r"\\{}", &normalized[8..]));
    }
    if crate::text::starts_with_ignore_case(&normalized, r"\\?\") {
        return Ok(normalized[4..].to_string());
    }
    Ok(normalized)
}

// ---- System.IO.Path / Directory, as .NET implements them on Windows ----

fn path_error(error: apfs_win::dotnet::PathApiError) -> Error {
    match error {
        apfs_win::dotnet::PathApiError::Argument(message) => Error::Argument(message.to_string()),
        apfs_win::dotnet::PathApiError::Io(e) => Error::Io(e.to_string()),
    }
}

fn get_full_path(path: &str) -> Result<String> {
    apfs_win::dotnet::get_full_path(path).map_err(path_error)
}

/// `Path.GetFileName`.
fn file_name(path: &str) -> &str {
    apfs_win::dotnet::get_file_name(path)
}

/// `Path.GetDirectoryName`.
fn directory_name(path: &str) -> Option<String> {
    apfs_win::dotnet::get_directory_name(path)
}

fn combine(a: &str, b: &str) -> String {
    apfs_win::dotnet::combine(a, b)
}

// ------------------------------------------------------------------ Windows identity source

/// `WindowsPipeEndpointIdentitySource`.
pub mod source {
    use super::*;
    use crate::win;
    use std::os::windows::io::{AsRawHandle, BorrowedHandle};
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::System::Pipes::{GetNamedPipeClientProcessId, GetNamedPipeServerProcessId};

    fn checked_process_id(process_id: u32) -> Result<i32> {
        if process_id == 0 || process_id > i32::MAX as u32 {
            return Err(Error::UnauthorizedAccess(
                "APFS Access pipe authentication failed. The endpoint process identifier is invalid.".into(),
            ));
        }
        Ok(process_id as i32)
    }

    /// `GetClientProcessId(serverStream)`.
    pub fn client_process_id(pipe: BorrowedHandle<'_>) -> Result<i32> {
        let mut process_id = 0u32;
        // SAFETY: `pipe` is borrowed from a live pipe handle for this call; `process_id` is a valid out pointer.
        if unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle() as HANDLE, &mut process_id) } == 0 {
            return Err(win::win32(win::last_error(), "Could not observe the named-pipe client process."));
        }
        checked_process_id(process_id)
    }

    /// `GetServerProcessId(clientStream)`.
    pub fn server_process_id(pipe: BorrowedHandle<'_>) -> Result<i32> {
        let mut process_id = 0u32;
        // SAFETY: `pipe` is borrowed from a live pipe handle for this call; `process_id` is a valid out pointer.
        if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle() as HANDLE, &mut process_id) } == 0 {
            return Err(win::win32(win::last_error(), "Could not observe the named-pipe server process."));
        }
        checked_process_id(process_id)
    }

    /// `GetCurrentProcessIdentity()`.
    pub fn current_process_identity() -> Result<PipeEndpointProcessIdentity> {
        process_identity(std::process::id() as i32)
    }

    /// `GetProcessIdentity(processId)`.
    pub fn process_identity(process_id: i32) -> Result<PipeEndpointProcessIdentity> {
        if process_id <= 0 {
            return Err(Error::Argument(
                "Specified argument was out of the range of valid values. (Parameter 'processId')".to_string(),
            ));
        }
        let process = win::open_process_query(process_id as u32)
            .map_err(|code| win::win32(code, format!("Could not open pipe endpoint process {process_id}.")))?;
        let image_path = get_full_path(&win::process_image_name(&process, process_id)?)?;
        let token = win::open_token(win_handle(&process))
            .map_err(|code| win::win32(code, format!("Could not open pipe endpoint process token {process_id}.")))?;
        let user = win::token_information(&token, win::TOKEN_USER)?;
        let session = win::token_information(&token, win::TOKEN_SESSION_ID)?;
        let label = win::token_information(&token, win::TOKEN_INTEGRITY_LEVEL)?;
        Ok(PipeEndpointProcessIdentity {
            process_id,
            user_sid: win::sid_at_start(&user, "The pipe endpoint token has no user SID.")?,
            session_id: win::session_id(&session),
            integrity_rid: win::integrity_rid(&label)?,
            image_path,
        })
    }

    fn win_handle(handle: &std::os::windows::io::OwnedHandle) -> HANDLE {
        use std::os::windows::io::AsRawHandle;
        handle.as_raw_handle() as HANDLE
    }
}

fn authenticate(
    observe_peer_process_id: impl Fn() -> Result<i32>,
    validate: impl Fn(&PipeEndpointProcessIdentity, &PipeEndpointProcessIdentity) -> Result<()>,
    endpoint_name: &str,
) -> Result<()> {
    let outcome = (|| {
        let first = observe_peer_process_id()?;
        let local = source::current_process_identity()?;
        let peer = source::process_identity(first)?;
        let second = observe_peer_process_id()?;
        if first != second || peer.process_id != first {
            return Err(Error::UnauthorizedAccess(format!(
                "APFS Access pipe authentication failed. The {endpoint_name} process identity changed during authentication."
            )));
        }
        validate(&local, &peer)
    })();
    match outcome {
        Ok(()) => Ok(()),
        Err(error @ Error::UnauthorizedAccess(_)) => Err(error),
        // Win32Exception, ArgumentException, IOException, InvalidOperationException,
        // NotSupportedException and SecurityException all become one refusal.
        Err(_) => Err(Error::UnauthorizedAccess(format!(
            "APFS Access pipe authentication failed. The {endpoint_name} Windows identity could not be verified."
        ))),
    }
}

/// `AuthenticateClient(serverStream)`: the service authenticates a connected client.
pub fn authenticate_client(pipe: std::os::windows::io::BorrowedHandle<'_>) -> Result<()> {
    authenticate(|| source::client_process_id(pipe), validate_client_for_service, "control client")
}

/// `AuthenticateServer(clientStream)`: the command line authenticate the pipe server.
pub fn authenticate_server(pipe: std::os::windows::io::BorrowedHandle<'_>) -> Result<()> {
    authenticate(|| source::server_process_id(pipe), validate_service_for_client, "service")
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOW: i32 = 0x1000;

    const USER_SID: &str = "S-1-5-21-100-200-300-1001";
    const SESSION_ID: i32 = 7;

    fn identity(process_id: i32, integrity_rid: i32, image_path: &str) -> PipeEndpointProcessIdentity {
        PipeEndpointProcessIdentity {
            process_id,
            user_sid: USER_SID.into(),
            session_id: SESSION_ID,
            integrity_rid,
            image_path: image_path.into(),
        }
    }

    fn with_path(i: &PipeEndpointProcessIdentity, path: &str) -> PipeEndpointProcessIdentity {
        PipeEndpointProcessIdentity { image_path: path.into(), ..i.clone() }
    }

    fn refused(r: Result<()>) -> bool {
        matches!(r, Err(Error::UnauthorizedAccess(_)))
    }

    #[test]
    fn production_policy_cannot_be_bypassed_with_pipe_name_casing() {
        assert!(is_required(&PIPE_NAME.to_uppercase()));
        assert!(is_required(&PIPE_NAME.to_lowercase()));
        assert!(!is_required("ApfsAccess.Tray.v1.fusion.0123456789abcdef0123456789abcdef"));
    }

    #[test]
    fn the_app_and_the_command_line_of_one_package_accept_each_other() {
        let app = identity(100, integrity::HIGH, r"D:\Package\ApfsAccess.Tray.exe");
        let split_app = with_path(&app, r"D:\Package\tray\ApfsAccess.Tray.exe");
        let cli = identity(201, integrity::MEDIUM, r"D:\Package\ApfsAccess.Cli.exe");
        let split_cli = with_path(&cli, r"D:\Package\cli\ApfsAccess.Cli.exe");
        for (app, cli) in [(&app, &cli), (&split_app, &cli), (&split_app, &split_cli)] {
            validate_client_for_service(app, cli).unwrap();
            validate_service_for_client(cli, app).unwrap();
        }
        let old = with_path(&app, r"D:\Package\service\ApfsAccess.Service.exe");
        assert!(refused(validate_service_for_client(&cli, &old)));
    }

    #[test]
    fn service_policy_rejects_unauthorized_control_clients() {
        let service = identity(100, integrity::HIGH, r"D:\Package\ApfsAccess.Tray.exe");
        let client = identity(200, integrity::MEDIUM, r"D:\Package\ApfsAccess.Cli.exe");
        let cases = [
            PipeEndpointProcessIdentity { process_id: service.process_id, ..client.clone() },
            PipeEndpointProcessIdentity { user_sid: "S-1-5-21-100-200-300-2002".into(), ..client.clone() },
            PipeEndpointProcessIdentity { session_id: SESSION_ID + 1, ..client.clone() },
            with_path(&client, r"D:\Other\ApfsAccess.Cli.exe"),
            with_path(&client, r"D:\Package\Untrusted.exe"),
            PipeEndpointProcessIdentity { integrity_rid: LOW, ..client.clone() },
        ];
        for client in cases {
            assert!(refused(validate_client_for_service(&service, &client)), "{client:?}");
        }
    }

    #[test]
    fn policy_rejects_local_system_session_zero_service() {
        let client = identity(200, integrity::MEDIUM, r"D:\Package\ApfsAccess.Cli.exe");
        let system = PipeEndpointProcessIdentity {
            process_id: 100,
            user_sid: "S-1-5-18".into(),
            session_id: 0,
            integrity_rid: integrity::HIGH,
            image_path: r"D:\Package\ApfsAccess.Tray.exe".into(),
        };
        assert!(refused(validate_client_for_service(&system, &client)));
        assert!(refused(validate_service_for_client(&client, &system)));
    }

    #[test]
    fn client_policy_rejects_unauthorized_or_squatted_servers() {
        let client = identity(200, integrity::MEDIUM, r"D:\Package\ApfsAccess.Cli.exe");
        let service = identity(100, integrity::HIGH, r"D:\Package\ApfsAccess.Tray.exe");
        let cases = [
            PipeEndpointProcessIdentity { process_id: client.process_id, ..service.clone() },
            PipeEndpointProcessIdentity { user_sid: "S-1-5-21-100-200-300-2002".into(), ..service.clone() },
            PipeEndpointProcessIdentity { session_id: SESSION_ID + 1, ..service.clone() },
            with_path(&service, r"D:\Other\ApfsAccess.Tray.exe"),
            with_path(&service, r"D:\Package\Squatter.exe"),
            PipeEndpointProcessIdentity { integrity_rid: integrity::MEDIUM, ..service.clone() },
            PipeEndpointProcessIdentity { integrity_rid: LOW, ..service.clone() },
        ];
        for s in cases {
            assert!(refused(validate_service_for_client(&client, &s)), "{s:?}");
        }
    }

    #[test]
    fn path_normalization_strips_device_prefixes() {
        assert_eq!(normalize_path(r"\\?\D:\Package\x.exe").unwrap(), r"D:\Package\x.exe");
        assert_eq!(normalize_path(r"\\?\UNC\srv\share\x.exe").unwrap(), r"\\srv\share\x.exe");
        assert_eq!(normalize_path(r"D:/Package/./sub/../x.exe").unwrap(), r"D:\Package\x.exe");
        assert!(refused(normalize_path("  ").map(|_| ())));
        assert!(matches!(normalize_path("D:\\a\0b"), Err(Error::Argument(_))));
    }

    #[test]
    fn windows_identity_source_reads_this_process() {
        let identity = source::current_process_identity().unwrap();
        assert_eq!(identity.process_id, std::process::id() as i32);
        assert!(identity.user_sid.starts_with("S-1-"), "{}", identity.user_sid);
        assert!(identity.integrity_rid >= LOW);
        assert!(identity.session_id >= 0);
        let exe = std::env::current_exe().unwrap();
        assert!(eq_ic(&identity.image_path, &get_full_path(exe.to_str().unwrap()).unwrap()), "{}", identity.image_path);
    }
}
