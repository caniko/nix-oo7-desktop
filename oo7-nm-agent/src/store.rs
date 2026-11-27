pub const SCHEMA: &str = "org.freedesktop.NetworkManager.Connection";
pub const ATTR_UUID: &str = "connection-uuid";
pub const ATTR_SETTING: &str = "setting-name";
pub const ATTR_KEY: &str = "setting-key";

pub const FLAG_ALLOW_INTERACTION: u32 = 0x1;
pub const FLAG_REQUEST_NEW: u32 = 0x2;

pub const OPENVPN_SERVICE: &str = "org.freedesktop.NetworkManager.openvpn";
/// NM `user.data` key; `suffix` means the server wants password + OTP in one field.
pub const USER_OTP_KEY: &str = "canix.oo7-nm-agent.otp";

pub fn secret_keys(setting_name: &str, hints: &[String]) -> Vec<String> {
    let hinted: Vec<String> = hints
        .iter()
        .filter(|hint| !hint.starts_with("x-vpn-message:"))
        .cloned()
        .collect();
    if !hinted.is_empty() {
        return hinted;
    }
    match setting_name {
        "vpn" => vec!["password".into()],
        "802-11-wireless-security" => vec!["psk".into()],
        "802-1x" => vec!["password".into()],
        _ => vec!["password".into()],
    }
}

pub fn parse_dialog_stdout(stdout: &str) -> Result<Vec<(String, String)>, &'static str> {
    if stdout.contains('\0') {
        return Err("auth-dialog response contains a NUL byte");
    }
    let mut pairs = Vec::new();
    let mut lines = stdout.split_inclusive('\n');
    loop {
        let key = lines
            .next()
            .and_then(|line| line.strip_suffix('\n'))
            .ok_or("auth-dialog response is incomplete")?;
        if key.is_empty() {
            return Ok(pairs);
        }
        let value = lines
            .next()
            .and_then(|line| line.strip_suffix('\n'))
            .ok_or("auth-dialog response is missing a value")?;
        pairs.push((key.to_string(), value.to_string()));
    }
}

pub fn vpn_details_stdin(data: &[(String, String)], secrets: &[(String, String)]) -> String {
    let mut out = String::new();
    // libnm's nm_vpn_service_plugin_read_vpn_details uses '=' continuation lines.
    for (tag, pairs) in [("DATA", data), ("SECRET", secrets)] {
        for (key, value) in pairs {
            out.push_str(&format!(
                "{tag}_KEY={}\n{tag}_VAL={}\n",
                key.replace('\n', "\n="),
                value.replace('\n', "\n=")
            ));
        }
    }
    out.push_str("DONE\n");
    out
}

pub fn item_label(connection_id: &str, setting_name: &str, key: &str) -> String {
    format!("{connection_id} ({setting_name}/{key})")
}

pub fn item_attributes<'a>(
    uuid: &'a str,
    setting_name: &'a str,
    key: &'a str,
) -> [(&'a str, &'a str); 4] {
    [
        ("xdg:schema", SCHEMA),
        (ATTR_UUID, uuid),
        (ATTR_SETTING, setting_name),
        (ATTR_KEY, key),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_keys_prefer_hints() {
        assert_eq!(
            secret_keys("vpn", &["password".into(), "x-vpn-message:hi".into()]),
            vec!["password"]
        );
        assert_eq!(secret_keys("vpn", &[]), vec!["password"]);
        assert_eq!(secret_keys("802-11-wireless-security", &[]), vec!["psk"]);
    }

    #[test]
    fn parse_dialog_stdout_pairs() {
        assert_eq!(
            parse_dialog_stdout("password\nsecret\ncert-pass\npin\n\n\n"),
            Ok(vec![
                ("password".into(), "secret".into()),
                ("cert-pass".into(), "pin".into()),
            ])
        );
        assert_eq!(parse_dialog_stdout("\n\n"), Ok(Vec::new()));
        assert_eq!(
            parse_dialog_stdout("password\n\ncert-pass\npin\n\n\n"),
            Ok(vec![
                ("password".into(), "".into()),
                ("cert-pass".into(), "pin".into())
            ])
        );
    }

    #[test]
    fn parse_dialog_stdout_rejects_incomplete_replies() {
        for reply in [
            "",
            "password\n",
            "password\nsecret\n",
            "password\n\n",
            "password\nsecret\0\n\n",
        ] {
            assert!(parse_dialog_stdout(reply).is_err());
        }
    }

    #[test]
    fn vpn_details_stdin_nm_plugin_format() {
        let body = vpn_details_stdin(
            &[
                ("connection-type".into(), "password-tls".into()),
                ("username".into(), "mitrovid".into()),
            ],
            &[("password".into(), "s3cret".into())],
        );
        assert_eq!(
            body,
            "DATA_KEY=connection-type\nDATA_VAL=password-tls\nDATA_KEY=username\nDATA_VAL=mitrovid\nSECRET_KEY=password\nSECRET_VAL=s3cret\nDONE\n"
        );
    }

    #[test]
    fn vpn_details_stdin_escapes_protocol_lines() {
        assert_eq!(
            vpn_details_stdin(
                &[("key\ncontinued".into(), "".into())],
                &[(
                    "password".into(),
                    "first\nDONE\nSECRET_KEY=injected\n".into()
                )],
            ),
            "DATA_KEY=key\n=continued\nDATA_VAL=\nSECRET_KEY=password\nSECRET_VAL=first\n=DONE\n=SECRET_KEY=injected\n=\nDONE\n"
        );
        assert_eq!(vpn_details_stdin(&[], &[]), "DONE\n");
    }

    #[test]
    fn item_attributes_match_libsecret_schema() {
        assert_eq!(
            item_attributes("uuid", "vpn", "password"),
            [
                ("xdg:schema", SCHEMA),
                (ATTR_UUID, "uuid"),
                (ATTR_SETTING, "vpn"),
                (ATTR_KEY, "password"),
            ]
        );
    }
}
