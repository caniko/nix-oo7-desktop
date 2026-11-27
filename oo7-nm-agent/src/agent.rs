use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, Command};
use tokio::sync::{watch, Mutex};
use tokio::time::timeout;
use zbus::zvariant::{ObjectPath, OwnedValue, Value};

use crate::store;

type SettingMap = HashMap<String, OwnedValue>;
type ConnectionMap = HashMap<String, SettingMap>;

const CAPABILITY_VPN: u32 = 1;
const AUTH_DIALOG_TIMEOUT: Duration = Duration::from_secs(120);
const HELPER_EXIT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_DIALOG_OUTPUT: usize = 64 * 1024;

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.freedesktop.NetworkManager.SecretAgent")]
pub enum AgentError {
    Failed(String),
    InvalidConnection(String),
    NoSecrets(String),
    UserCanceled(String),
    AgentCanceled(String),
}

pub struct Agent {
    keyring: oo7::Keyring,
    openvpn_auth_dialog: Option<PathBuf>,
    pending: Mutex<HashMap<(String, String), watch::Sender<bool>>>,
}

impl Agent {
    pub fn new(keyring: oo7::Keyring, openvpn_auth_dialog: Option<PathBuf>) -> Self {
        Self {
            keyring,
            openvpn_auth_dialog,
            pending: Mutex::new(HashMap::new()),
        }
    }
}

#[zbus::interface(name = "org.freedesktop.NetworkManager.SecretAgent")]
impl Agent {
    async fn get_secrets(
        &self,
        connection: ConnectionMap,
        connection_path: ObjectPath<'_>,
        setting_name: &str,
        hints: Vec<String>,
        flags: u32,
    ) -> Result<ConnectionMap, AgentError> {
        let uuid = setting_string(&connection, "connection", "uuid")
            .ok_or_else(|| AgentError::InvalidConnection("connection.uuid is missing".into()))?;
        let request = (connection_path.to_string(), setting_name.to_string());
        let (cancel, mut cancelled) = watch::channel(false);
        if let Some(previous) = self
            .pending
            .lock()
            .await
            .insert(request.clone(), cancel.clone())
        {
            let _ = previous.send(true);
        }
        let result = async {
            if setting_name == "vpn" && otp_suffix(&connection) {
                // Never send the bare password: each failed login may count toward a lockout.
                if flags & store::FLAG_ALLOW_INTERACTION == 0 {
                    return Err(no_secrets());
                }
                return self.prompt_otp(&connection, &uuid, &mut cancelled).await;
            }
            let keys = store::secret_keys(setting_name, &hints);
            if flags & store::FLAG_REQUEST_NEW == 0 {
                let lookup = tokio::select! {
                    biased;
                    _ = cancelled.changed() => return Err(agent_canceled()),
                    result = timeout(Duration::from_secs(10), self.lookup_keys(&uuid, setting_name, &keys)) => result,
                };
                match lookup {
                    Ok(Some(secrets)) => return Ok(secrets),
                    Ok(None) => {}
                    Err(_) => tracing::warn!("timed out looking up stored NetworkManager secrets"),
                }
            }
            if flags & store::FLAG_ALLOW_INTERACTION == 0 {
                return Err(no_secrets());
            }
            let prompted = self
                .prompt(&connection, &uuid, setting_name, &hints, flags, &mut cancelled)
                .await?;
            if prompted.is_empty() {
                return Err(no_secrets());
            }
            Ok(prompted)
        }
        .await;
        let mut pending = self.pending.lock().await;
        // A canceled request may finish after NetworkManager has started its retry.
        if pending
            .get(&request)
            .is_some_and(|current| current.same_channel(&cancel))
        {
            pending.remove(&request);
        }
        result
    }

    async fn cancel_get_secrets(
        &self,
        connection_path: ObjectPath<'_>,
        setting_name: &str,
    ) -> zbus::fdo::Result<()> {
        let request = (connection_path.to_string(), setting_name.to_string());
        if let Some(cancel) = self.pending.lock().await.remove(&request) {
            let _ = cancel.send(true);
        }
        Ok(())
    }

    async fn save_secrets(
        &self,
        connection: ConnectionMap,
        _connection_path: ObjectPath<'_>,
    ) -> zbus::fdo::Result<()> {
        let uuid = match setting_string(&connection, "connection", "uuid") {
            Some(uuid) => uuid,
            None => return Ok(()),
        };
        let id = setting_string(&connection, "connection", "id").unwrap_or_else(|| uuid.clone());
        for (setting_name, pairs) in iter_secret_pairs(&connection) {
            for (key, value) in pairs {
                self.store_item(&id, &uuid, &setting_name, &key, &value)
                    .await
                    .map_err(|err| zbus::fdo::Error::Failed(err.to_string()))?;
            }
        }
        Ok(())
    }

    async fn delete_secrets(
        &self,
        connection: ConnectionMap,
        _connection_path: ObjectPath<'_>,
    ) -> zbus::fdo::Result<()> {
        let Some(uuid) = setting_string(&connection, "connection", "uuid") else {
            return Ok(());
        };
        self.keyring
            .delete(&[(store::ATTR_UUID, uuid.as_str())])
            .await
            .map_err(|err| zbus::fdo::Error::Failed(err.to_string()))?;
        Ok(())
    }
}

impl Agent {
    async fn lookup_keys(
        &self,
        uuid: &str,
        setting_name: &str,
        keys: &[String],
    ) -> Option<ConnectionMap> {
        let mut pairs = Vec::new();
        for key in keys {
            match self.lookup_item(uuid, setting_name, key).await {
                Ok(Some(value)) => pairs.push((key.clone(), value)),
                Ok(None) => return None,
                Err(err) => {
                    tracing::warn!(error = %err, uuid, setting_name, key, "oo7 lookup failed");
                    return None;
                }
            }
        }
        if pairs.is_empty() {
            None
        } else {
            Some(secrets_connection(setting_name, &pairs))
        }
    }

    async fn lookup_item(
        &self,
        uuid: &str,
        setting_name: &str,
        key: &str,
    ) -> Result<Option<String>, Box<oo7::Error>> {
        let items = self
            .keyring
            .search_items(&store::item_attributes(uuid, setting_name, key))
            .await?;
        let Some(item) = items.into_iter().next() else {
            return Ok(None);
        };
        let secret = item.secret().await?;
        Ok(Some(String::from_utf8_lossy(&secret).into_owned()))
    }

    async fn store_item(
        &self,
        connection_id: &str,
        uuid: &str,
        setting_name: &str,
        key: &str,
        value: &str,
    ) -> Result<(), Box<oo7::Error>> {
        self.keyring
            .create_item(
                &store::item_label(connection_id, setting_name, key),
                &store::item_attributes(uuid, setting_name, key),
                value,
                true,
            )
            .await?;
        Ok(())
    }

    async fn prompt(
        &self,
        connection: &ConnectionMap,
        uuid: &str,
        setting_name: &str,
        hints: &[String],
        flags: u32,
        cancelled: &mut watch::Receiver<bool>,
    ) -> Result<ConnectionMap, AgentError> {
        if setting_name != "vpn" {
            return Err(AgentError::Failed(format!(
                "no interactive prompt for setting {setting_name}"
            )));
        }
        let service = setting_string(connection, "vpn", "service-type")
            .ok_or_else(|| AgentError::InvalidConnection("vpn.service-type is missing".into()))?;
        if service != store::OPENVPN_SERVICE {
            return Err(AgentError::Failed(format!(
                "no interactive prompt for {service}"
            )));
        }
        let dialog = self
            .openvpn_auth_dialog
            .as_deref()
            .ok_or_else(|| AgentError::Failed("OO7_NM_OPENVPN_AUTH_DIALOG is unset".into()))?;
        let id = setting_string(connection, "connection", "id").unwrap_or_else(|| uuid.to_string());
        let pairs =
            run_openvpn_dialog(dialog, uuid, &id, hints, connection, flags, cancelled).await?;
        Ok(secrets_connection(setting_name, &pairs))
    }

    /// Password + OTP in one field: keep the password in oo7 and prompt only for the OTP.
    // ponytail: a wrong stored password only shows up as repeated OTP prompts; reset it with
    // `nmcli connection modify <id> vpn.secrets password=...` (SaveSecrets replaces the item).
    async fn prompt_otp(
        &self,
        connection: &ConnectionMap,
        uuid: &str,
        cancelled: &mut watch::Receiver<bool>,
    ) -> Result<ConnectionMap, AgentError> {
        let dialog = self
            .openvpn_auth_dialog
            .as_deref()
            .ok_or_else(|| AgentError::Failed("OO7_NM_OPENVPN_AUTH_DIALOG is unset".into()))?;
        let id = setting_string(connection, "connection", "id").unwrap_or_else(|| uuid.to_string());
        let data = otp_dialog_data(connection);
        let lookup = tokio::select! {
            biased;
            _ = cancelled.changed() => return Err(agent_canceled()),
            result = timeout(Duration::from_secs(10), self.lookup_item(uuid, "vpn", "password")) => result,
        };
        let password = match lookup {
            Ok(Ok(Some(password))) => password,
            Ok(Ok(None)) => {
                let message = format!(
                    "Enter your {id} password without the one-time code. It will be saved in your keyring."
                );
                let password =
                    run_password_dialog(dialog, uuid, &id, &message, &data, cancelled).await?;
                self.store_item(&id, uuid, "vpn", "password", &password)
                    .await
                    .map_err(|err| AgentError::Failed(format!("oo7 store: {err}")))?;
                password
            }
            // Do not re-prompt and overwrite the stored password on a transient keyring error.
            Ok(Err(err)) => return Err(AgentError::Failed(format!("oo7 lookup: {err}"))),
            Err(_) => {
                return Err(AgentError::Failed(
                    "timed out looking up the stored password".into(),
                ));
            }
        };
        let message = format!("Enter the one-time code for {id}.");
        let otp = run_password_dialog(dialog, uuid, &id, &message, &data, cancelled).await?;
        Ok(secrets_connection(
            "vpn",
            &[("password".into(), format!("{password}{otp}"))],
        ))
    }
}

fn otp_suffix(connection: &ConnectionMap) -> bool {
    setting_map(connection, "user")
        .and_then(|user| user.get("data"))
        .and_then(owned_str_map)
        .is_some_and(|data| {
            data.get(store::USER_OTP_KEY)
                .is_some_and(|mode| mode == "suffix")
        })
}

/// VPN data for the OTP dialogs; NOT_SAVED keeps the dialog from prefilling the stored password.
fn otp_dialog_data(connection: &ConnectionMap) -> Vec<(String, String)> {
    let mut data: Vec<_> = vpn_data_pairs(connection)
        .into_iter()
        .filter(|(key, _)| key != "password-flags")
        .collect();
    data.push(("password-flags".into(), "2".into()));
    data
}

fn no_secrets() -> AgentError {
    AgentError::NoSecrets("no secrets available".into())
}

fn agent_canceled() -> AgentError {
    AgentError::AgentCanceled("NetworkManager canceled the secrets request".into())
}

fn setting_map<'a>(connection: &'a ConnectionMap, name: &str) -> Option<&'a SettingMap> {
    connection.get(name)
}

fn setting_string(connection: &ConnectionMap, setting: &str, key: &str) -> Option<String> {
    owned_string(setting_map(connection, setting)?.get(key)?)
}

fn owned_string(value: &OwnedValue) -> Option<String> {
    if let Ok(value) = <&str>::try_from(value) {
        return Some(value.to_string());
    }
    String::try_from(value.clone()).ok()
}

fn owned_str_map(value: &OwnedValue) -> Option<HashMap<String, String>> {
    HashMap::<String, String>::try_from(value.clone()).ok()
}

fn iter_secret_pairs(connection: &ConnectionMap) -> Vec<(String, Vec<(String, String)>)> {
    let mut out = Vec::new();
    if let Some(vpn) = setting_map(connection, "vpn") {
        let mut pairs = Vec::new();
        if let Some(secrets) = vpn.get("secrets").and_then(owned_str_map) {
            pairs.extend(secrets);
        }
        for key in ["password", "cert-pass", "http-proxy-password"] {
            if let Some(value) = vpn.get(key).and_then(owned_string) {
                pairs.push((key.to_string(), value));
            }
        }
        if !pairs.is_empty() {
            out.push(("vpn".into(), pairs));
        }
    }
    if let Some(wifi) = setting_map(connection, "802-11-wireless-security") {
        let mut pairs = Vec::new();
        for key in ["psk", "wep-key0", "wep-key1", "wep-key2", "wep-key3"] {
            if let Some(value) = wifi.get(key).and_then(owned_string) {
                pairs.push((key.to_string(), value));
            }
        }
        if !pairs.is_empty() {
            out.push(("802-11-wireless-security".into(), pairs));
        }
    }
    out
}

fn vpn_data_pairs(connection: &ConnectionMap) -> Vec<(String, String)> {
    let Some(vpn) = setting_map(connection, "vpn") else {
        return Vec::new();
    };
    let mut pairs = Vec::new();
    if let Some(data) = vpn.get("data").and_then(owned_str_map) {
        pairs.extend(data);
    }
    for (key, value) in vpn {
        if key == "data" || key == "secrets" || key == "service-type" {
            continue;
        }
        if let Some(value) = owned_string(value) {
            pairs.push((key.clone(), value));
        }
    }
    pairs
}

fn secrets_connection(setting_name: &str, pairs: &[(String, String)]) -> ConnectionMap {
    if pairs.is_empty() {
        return ConnectionMap::new();
    }
    let mut setting = SettingMap::new();
    if setting_name == "vpn" {
        setting.insert(
            "secrets".into(),
            OwnedValue::from(pairs.iter().cloned().collect::<HashMap<_, _>>()),
        );
    } else {
        for (key, value) in pairs {
            if let Ok(owned) = OwnedValue::try_from(Value::from(value.as_str())) {
                setting.insert(key.clone(), owned);
            }
        }
    }
    let mut connection = ConnectionMap::new();
    connection.insert(setting_name.to_string(), setting);
    connection
}

async fn run_openvpn_dialog(
    dialog: &Path,
    uuid: &str,
    id: &str,
    hints: &[String],
    connection: &ConnectionMap,
    flags: u32,
    cancelled: &mut watch::Receiver<bool>,
) -> Result<Vec<(String, String)>, AgentError> {
    let mut command = openvpn_dialog_command(dialog, uuid, id, hints);
    if flags & store::FLAG_REQUEST_NEW != 0 {
        command.arg("-r");
    }
    let child = command
        .spawn()
        .map_err(|err| AgentError::Failed(format!("spawn auth-dialog: {err}")))?;
    let secrets = if flags & store::FLAG_REQUEST_NEW == 0 {
        iter_secret_pairs(connection)
            .into_iter()
            .find_map(|(setting, pairs)| (setting == "vpn").then_some(pairs))
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let stdin_body = store::vpn_details_stdin(&vpn_data_pairs(connection), &secrets);
    run_auth_dialog(child, &stdin_body, cancelled, AUTH_DIALOG_TIMEOUT).await
}

fn openvpn_dialog_command<S: AsRef<std::ffi::OsStr>>(
    dialog: &Path,
    uuid: &str,
    id: &str,
    hints: &[S],
) -> Command {
    let mut command = Command::new(dialog);
    command
        .arg("-u")
        .arg(uuid)
        .arg("-n")
        .arg(id)
        .arg("-s")
        .arg(store::OPENVPN_SERVICE)
        .arg("-i")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);
    for hint in hints {
        command.arg("-t").arg(hint);
    }
    command
}

/// Ask for one value in the dialog's password field, with `message` as the prompt.
async fn run_password_dialog(
    dialog: &Path,
    uuid: &str,
    id: &str,
    message: &str,
    data: &[(String, String)],
    cancelled: &mut watch::Receiver<bool>,
) -> Result<String, AgentError> {
    let hints = ["password".to_string(), format!("x-vpn-message:{message}")];
    let child = openvpn_dialog_command(dialog, uuid, id, &hints)
        .spawn()
        .map_err(|err| AgentError::Failed(format!("spawn auth-dialog: {err}")))?;
    let stdin_body = store::vpn_details_stdin(data, &[]);
    run_auth_dialog(child, &stdin_body, cancelled, AUTH_DIALOG_TIMEOUT)
        .await?
        .into_iter()
        .find_map(|(key, value)| (key == "password" && !value.is_empty()).then_some(value))
        .ok_or_else(no_secrets)
}

async fn run_auth_dialog(
    mut child: Child,
    stdin_body: &str,
    cancelled: &mut watch::Receiver<bool>,
    deadline: Duration,
) -> Result<Vec<(String, String)>, AgentError> {
    // Tokio's kill() waits/reaps; kill_on_drop also covers an abandoned handler.
    // https://docs.rs/tokio/latest/tokio/process/struct.Child.html#method.kill
    let result = tokio::select! {
        biased;
        _ = cancelled.changed() => Err(agent_canceled()),
        result = timeout(deadline, exchange_auth_dialog(&mut child, stdin_body)) => {
            result.unwrap_or_else(|_| Err(AgentError::Failed("auth-dialog timed out".into())))
        }
    };
    if result.is_err() && !matches!(child.try_wait(), Ok(Some(_))) {
        match timeout(HELPER_EXIT_TIMEOUT, child.kill()).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => tracing::warn!(error = %err, "could not reap auth-dialog"),
            Err(_) => tracing::warn!("timed out reaping auth-dialog"),
        }
    }
    result
}

async fn exchange_auth_dialog(
    child: &mut Child,
    stdin_body: &str,
) -> Result<Vec<(String, String)>, AgentError> {
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| AgentError::Failed("auth-dialog stdin missing".into()))?;
    stdin
        .write_all(stdin_body.as_bytes())
        .await
        .map_err(|err| AgentError::Failed(format!("auth-dialog stdin: {err}")))?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| AgentError::Failed("auth-dialog stdout missing".into()))?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 256];
    loop {
        let n = stdout
            .read(&mut chunk)
            .await
            .map_err(|err| AgentError::Failed(format!("auth-dialog stdout: {err}")))?;
        if n == 0 {
            break;
        }
        if buf.len() + n > MAX_DIALOG_OUTPUT {
            return Err(AgentError::Failed(
                "auth-dialog response is too large".into(),
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
        // An empty KEY line ends the reply; an empty VALUE is not a terminator.
        // ponytail: rescanning is capped at 64 KiB; use incremental framing if raised.
        if buf
            .split_inclusive(|byte| *byte == b'\n')
            .step_by(2)
            .any(|line| line == b"\n")
        {
            break;
        }
    }
    let _ = stdin.write_all(b"QUIT\n").await;
    drop(stdin);
    let status = timeout(HELPER_EXIT_TIMEOUT, child.wait())
        .await
        .map_err(|_| AgentError::Failed("auth-dialog did not exit after QUIT".into()))?
        .map_err(|err| AgentError::Failed(format!("auth-dialog wait: {err}")))?;
    if !status.success() {
        if status.code() == Some(1) {
            return Err(AgentError::UserCanceled(
                "auth-dialog canceled or failed".into(),
            ));
        }
        return Err(AgentError::Failed(format!("auth-dialog exited {status}")));
    }
    let stdout = std::str::from_utf8(&buf)
        .map_err(|_| AgentError::Failed("auth-dialog response is not UTF-8".into()))?;
    store::parse_dialog_stdout(stdout).map_err(|err| AgentError::Failed(err.into()))
}

#[zbus::proxy(
    interface = "org.freedesktop.NetworkManager.AgentManager",
    default_service = "org.freedesktop.NetworkManager",
    default_path = "/org/freedesktop/NetworkManager/AgentManager"
)]
trait AgentManager {
    fn register(&self, identifier: &str) -> zbus::Result<()>;
    fn register_with_capabilities(&self, identifier: &str, capabilities: u32) -> zbus::Result<()>;
}

pub async fn serve(agent: Agent) -> zbus::Result<()> {
    let connection = zbus::Connection::system().await?;
    connection
        .object_server()
        .at("/org/freedesktop/NetworkManager/SecretAgent", agent)
        .await?;
    let manager = AgentManagerProxy::new(&connection).await?;
    manager
        .register_with_capabilities("oo7-nm-agent", CAPABILITY_VPN)
        .await?;
    tracing::info!("registered NetworkManager secret agent");
    std::future::pending::<()>().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vpn_reply_nests_secrets() {
        let pairs = vec![("password".into(), "test-password".into())];
        let reply = secrets_connection("vpn", &pairs);
        let vpn = &reply["vpn"];
        assert_eq!(vpn.len(), 1);
        assert_eq!(
            vpn.get("secrets").and_then(owned_str_map),
            Some(pairs.into_iter().collect())
        );
        assert_eq!(iter_secret_pairs(&reply).len(), 1);
    }

    #[test]
    fn wifi_reply_keeps_direct_secret_properties() {
        let reply = secrets_connection(
            "802-11-wireless-security",
            &[("psk".into(), "test-password".into())],
        );
        assert_eq!(
            setting_string(&reply, "802-11-wireless-security", "psk").as_deref(),
            Some("test-password")
        );
    }

    #[test]
    fn empty_dialog_reply_does_not_report_secrets() {
        assert!(secrets_connection("vpn", &[]).is_empty());
    }

    fn helper(script: &str) -> tokio::process::Child {
        Command::new("sh")
            .arg("-c")
            .arg(script)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap()
    }

    fn assert_reaped(pid: u32) {
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "helper {pid} was not reaped"
        );
    }

    #[tokio::test]
    async fn dialog_round_trip_reads_done_and_sends_quit() {
        let child = helper(
            "while IFS= read -r line; do [ \"$line\" = DONE ] && break; done\n\
             printf 'password\\nfixture-secret\\n\\n\\n'\n\
             IFS= read -r line\n\
             [ \"$line\" = QUIT ]",
        );
        let pid = child.id().unwrap();
        let (_cancel, mut cancelled) = watch::channel(false);
        let result = run_auth_dialog(child, "DONE\n", &mut cancelled, Duration::from_secs(2)).await;
        assert_eq!(
            result.unwrap(),
            vec![("password".into(), "fixture-secret".into())]
        );
        assert_reaped(pid);
    }

    #[tokio::test]
    async fn dialog_timeout_kills_and_reaps_helper() {
        let large_input = "x".repeat(128 * 1024);
        for input in ["DONE\n", large_input.as_str()] {
            let child = helper("exec sleep 60");
            let pid = child.id().unwrap();
            let (_cancel, mut cancelled) = watch::channel(false);
            let result =
                run_auth_dialog(child, input, &mut cancelled, Duration::from_millis(40)).await;
            assert!(matches!(result, Err(AgentError::Failed(_))));
            assert_reaped(pid);
        }
    }

    #[tokio::test]
    async fn dialog_cancellation_kills_and_reaps_helper() {
        let child = helper("exec sleep 60");
        let pid = child.id().unwrap();
        let (cancel, mut cancelled) = watch::channel(false);
        cancel.send(true).unwrap();
        let result = run_auth_dialog(child, "DONE\n", &mut cancelled, Duration::from_secs(2)).await;
        assert!(matches!(result, Err(AgentError::AgentCanceled(_))));
        assert_reaped(pid);
    }

    #[tokio::test]
    async fn dialog_failure_and_malformed_output_are_rejected() {
        for script in ["exit 7", "printf 'password\\n'", "printf '\\377\\n\\n'"] {
            let child = helper(script);
            let pid = child.id().unwrap();
            let (_cancel, mut cancelled) = watch::channel(false);
            assert!(
                run_auth_dialog(child, "DONE\n", &mut cancelled, Duration::from_secs(2))
                    .await
                    .is_err()
            );
            assert_reaped(pid);
        }
    }

    #[tokio::test]
    async fn dialog_response_does_not_allow_an_unbounded_exit_wait() {
        let child = helper("printf 'password\\nfixture-secret\\n\\n\\n'; exec sleep 60");
        let pid = child.id().unwrap();
        let (_cancel, mut cancelled) = watch::channel(false);
        assert!(
            run_auth_dialog(child, "DONE\n", &mut cancelled, Duration::from_millis(40))
                .await
                .is_err()
        );
        assert_reaped(pid);
    }

    #[tokio::test]
    async fn dialog_output_is_bounded() {
        let child = helper("while :; do printf 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'; done");
        let pid = child.id().unwrap();
        let (_cancel, mut cancelled) = watch::channel(false);
        let result = run_auth_dialog(child, "DONE\n", &mut cancelled, Duration::from_secs(2)).await;
        assert!(
            matches!(result, Err(AgentError::Failed(message)) if message.contains("too large"))
        );
        assert_reaped(pid);
    }

    #[tokio::test]
    async fn cancellation_is_scoped_to_connection_and_setting() {
        // Cancellation does not access the keyring.
        let agent = Agent::new(oo7::Keyring::File(Default::default()), None);
        let (cancel, cancelled) = watch::channel(false);
        let (other, other_cancelled) = watch::channel(false);
        agent.pending.lock().await.extend([
            (("/connection/1".into(), "vpn".into()), cancel),
            (("/connection/1".into(), "802-1x".into()), other),
        ]);
        agent
            .cancel_get_secrets(ObjectPath::try_from("/connection/2").unwrap(), "vpn")
            .await
            .unwrap();
        assert!(!*cancelled.borrow());
        agent
            .cancel_get_secrets(ObjectPath::try_from("/connection/1").unwrap(), "vpn")
            .await
            .unwrap();
        assert!(*cancelled.borrow());
        assert!(!*other_cancelled.borrow());
        assert!(!agent
            .pending
            .lock()
            .await
            .contains_key(&("/connection/1".into(), "vpn".into())));
    }

    #[tokio::test]
    async fn completed_requests_do_not_block_retries() {
        // REQUEST_NEW with no interaction does not access this keyring.
        let agent = Agent::new(oo7::Keyring::File(Default::default()), None);
        for _ in 0..2 {
            let connection = HashMap::from([(
                "connection".into(),
                HashMap::from([(
                    "uuid".into(),
                    OwnedValue::try_from(Value::from("synthetic-uuid")).unwrap(),
                )]),
            )]);
            let result = agent
                .get_secrets(
                    connection,
                    ObjectPath::try_from("/connection/1").unwrap(),
                    "vpn",
                    Vec::new(),
                    store::FLAG_REQUEST_NEW,
                )
                .await;
            assert!(matches!(result, Err(AgentError::NoSecrets(_))));
            assert!(agent.pending.lock().await.is_empty());
        }
    }

    fn str_value(value: &str) -> OwnedValue {
        OwnedValue::try_from(Value::from(value)).unwrap()
    }

    fn otp_connection(mode: &str) -> ConnectionMap {
        let data = |pairs: &[(&str, &str)]| {
            OwnedValue::from(
                pairs
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect::<HashMap<_, _>>(),
            )
        };
        HashMap::from([
            (
                "connection".into(),
                HashMap::from([("uuid".into(), str_value("synthetic-uuid"))]),
            ),
            (
                "user".into(),
                HashMap::from([(
                    "data".into(),
                    data(&[(store::USER_OTP_KEY, mode), ("other.key", "suffix")]),
                )]),
            ),
            (
                "vpn".into(),
                HashMap::from([
                    ("service-type".into(), str_value(store::OPENVPN_SERVICE)),
                    (
                        "data".into(),
                        data(&[("password-flags", "1"), ("username", "synthetic")]),
                    ),
                ]),
            ),
        ])
    }

    #[test]
    fn otp_suffix_requires_the_canix_key() {
        assert!(otp_suffix(&otp_connection("suffix")));
        assert!(!otp_suffix(&otp_connection("off")));
        assert!(!otp_suffix(&HashMap::new()));
    }

    #[test]
    fn otp_dialog_never_prefills_the_stored_password() {
        let body = store::vpn_details_stdin(&otp_dialog_data(&otp_connection("suffix")), &[]);
        assert_eq!(body.matches("DATA_KEY=password-flags\n").count(), 1);
        assert!(body.contains("DATA_KEY=password-flags\nDATA_VAL=2\n"));
        assert!(body.contains("DATA_KEY=username\nDATA_VAL=synthetic\n"));
        assert!(!body.contains("SECRET_KEY"));
    }

    #[tokio::test]
    async fn otp_without_interaction_sends_nothing() {
        // Returns before the keyring or dialog are touched.
        let agent = Agent::new(oo7::Keyring::File(Default::default()), None);
        let result = agent
            .get_secrets(
                otp_connection("suffix"),
                ObjectPath::try_from("/connection/1").unwrap(),
                "vpn",
                Vec::new(),
                0,
            )
            .await;
        assert!(matches!(result, Err(AgentError::NoSecrets(_))));
    }
}
