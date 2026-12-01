use anyhow::{Context, Result};

use crate::product::Product;

/// Keyring service the Agent Gateway connections are saved under. It predates
/// the Agent Stream service, so it carries no product suffix.
const AGENT_GATEWAY_SERVICE: &str = "affinidi-trust-fabric-cli";

/// Keyring service the Agent Stream connections are saved under, so an Agent
/// Stream connection named `default` never shares an entry with the Agent
/// Gateway one.
const AGENT_STREAM_SERVICE: &str = "affinidi-trust-fabric-cli/agent-stream";

pub trait CredentialStore {
    /// The product whose connections this store keeps. Messages about a
    /// connection read it, so they name that product's connections and its
    /// `fabric` command group. It has no default, so a new store has to name
    /// its product.
    fn product(&self) -> Product;

    fn get_token(
        &self,
        connection: &str,
    ) -> Result<Option<String>>;
    fn set_token(
        &self,
        connection: &str,
        token: &str,
    ) -> Result<()>;
    fn delete_token(
        &self,
        connection: &str,
    ) -> Result<()>;

    /// The host a connection's token was issued for, which login saves beside
    /// the token so the token is only ever sent back there. `None` for a
    /// connection saved before this was recorded.
    fn get_bound_host(
        &self,
        connection: &str,
    ) -> Result<Option<String>> {
        self.get_token(&bound_host_key(connection))
    }

    fn set_bound_host(
        &self,
        connection: &str,
        host: &str,
    ) -> Result<()> {
        self.set_token(&bound_host_key(connection), host)
    }

    fn delete_bound_host(
        &self,
        connection: &str,
    ) -> Result<()> {
        self.delete_token(&bound_host_key(connection))
    }
}

/// The keyring service the connections of `product` are saved under.
fn keyring_service(product: Product) -> &'static str {
    match product {
        Product::AgentGateway => AGENT_GATEWAY_SERVICE,
        Product::AgentStream => AGENT_STREAM_SERVICE,
    }
}

/// What to tell a user whose profile `connection` of `product` was removed
/// from the config file while deleting its keyring entries failed with
/// `error`: its token and bound host may still be in the keyring, and how to
/// delete both entries with the operating system's own tool, since `config
/// remove` refuses a name that is no longer in the file. The example command
/// is left out when the name had to be cleaned for the terminal, since it
/// would then name another entry.
pub fn keyring_entries_left_warning(
    product: Product,
    connection: &str,
    error: &anyhow::Error,
) -> String {
    let service = keyring_service(product);
    let shown = crate::client::sanitize_whole(connection);
    let reason = crate::client::sanitize_for_terminal(&error.root_cause().to_string());
    let how = if shown == connection {
        delete_entry_how(service, connection, &bound_host_key(connection)).unwrap_or_default()
    } else {
        String::new()
    };
    format!(
        "warning: '{shown}' was removed from the config file, but its token could not be deleted from the OS \
         keyring ({reason}), so the token may still be stored there. To delete it, remove the entries for service \
         '{service}' with the accounts '{shown}' and '{}'{how}",
        bound_host_key(&shown)
    )
}

/// `value` as one POSIX shell word: in single quotes, with each single quote
/// in it closed, escaped and reopened, so a pasted command never runs part
/// of a connection name.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn shell_word(value: &str) -> String {
    format!("'{}'", value.replace('\'', r"'\''"))
}

/// How to delete the keyring entries `account` and `bound_host` of `service`
/// with the macOS tool.
#[cfg(target_os = "macos")]
fn delete_entry_how(
    service: &str,
    account: &str,
    bound_host: &str,
) -> Option<String> {
    let [service, account, bound_host] = [service, account, bound_host].map(shell_word);
    Some(format!(
        ", for example: security delete-generic-password -s {service} -a {account}; security \
         delete-generic-password -s {service} -a {bound_host}"
    ))
}

/// How to delete the keyring entries `account` and `bound_host` of `service`
/// with the Secret Service tool.
#[cfg(target_os = "linux")]
fn delete_entry_how(
    service: &str,
    account: &str,
    bound_host: &str,
) -> Option<String> {
    let [service, account, bound_host] = [service, account, bound_host].map(shell_word);
    Some(format!(
        ", for example: secret-tool clear service {service} username {account}; secret-tool clear service \
         {service} username {bound_host}"
    ))
}

/// How to delete the keyring entries `account` and `bound_host` of `service`
/// with the Windows tool, which names an entry `<account>.<service>`. `cmd`
/// has no quoting that makes every character literal, so there is no example
/// for a name with anything but letters, digits and `-_.#@/+:=`.
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn delete_entry_how(
    service: &str,
    account: &str,
    bound_host: &str,
) -> Option<String> {
    let plain = |value: &str| {
        value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.#@/+:=".contains(c))
    };
    (plain(service) && plain(account) && plain(bound_host))
        .then(|| format!(", for example: cmdkey /delete:{account}.{service} and cmdkey /delete:{bound_host}.{service}"))
}

/// Account key the bound host of `connection` is kept under, next to its token.
fn bound_host_key(connection: &str) -> String {
    format!("{connection}#bound-host")
}

/// The OS keyring, with every entry under one product's service name, so the
/// connections of two products never share an entry.
pub struct OsCredentialStore {
    service: &'static str,
    product: Product,
}

impl OsCredentialStore {
    /// The store of the Agent Gateway connections.
    pub fn new() -> Self {
        Self {
            service: AGENT_GATEWAY_SERVICE,
            product: Product::AgentGateway,
        }
    }

    /// The store of the Agent Stream connections.
    #[cfg(feature = "agent-stream")]
    pub fn agent_stream() -> Self {
        Self {
            service: AGENT_STREAM_SERVICE,
            product: Product::AgentStream,
        }
    }

    fn entry(
        &self,
        connection: &str,
    ) -> Result<keyring::Entry> {
        keyring::Entry::new(self.service, connection)
            .with_context(|| format!("open OS keyring entry for connection '{connection}'"))
    }
}

/// Opening of every hint for an error from a Linux machine where no Secret
/// Service keyring can be reached over D-Bus, such as a server with no
/// desktop session.
#[cfg(target_os = "linux")]
const NO_KEYRING: &str = "no OS keyring can be reached over D-Bus here, as on a server with no desktop session";

/// Opening of every hint for an error from a Mac where no keychain can be
/// reached, such as a CI job or an SSH session with no login keychain.
#[cfg(target_os = "macos")]
const NO_KEYRING: &str = "no macOS keychain can be reached here, as in a CI job or a session with no login keychain";

/// Opening of every hint where no OS keyring can be reached. Not used on
/// Windows, where [`is_unreachable_keyring`] accepts no error.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
const NO_KEYRING: &str = "no OS keyring can be reached here";

/// `error` with a hint to set FABRIC_HOST and FABRIC_TOKEN added when it
/// comes from a keyring call that failed because no keyring could be reached:
/// on Linux, D-Bus or the Secret Service; on macOS, any keychain. Every other
/// error, including a locked keyring or a dismissed unlock prompt, is
/// returned as it is.
pub fn add_no_keyring_hint(error: anyhow::Error) -> anyhow::Error {
    if comes_from_unreachable_keyring(&error) {
        error.context(format!(
            "{NO_KEYRING}, so saved connections can't be used; set FABRIC_HOST and FABRIC_TOKEN to run a command \
             without one"
        ))
    } else {
        error
    }
}

/// `error` from moving the plaintext token of `connection` in `config_file`
/// into the keyring, with a hint added when that failed because D-Bus or the
/// Secret Service could not be reached. The move runs again on every command
/// that may use the keyring until the tokens are gone from the file, and it
/// covers every saved connection, not only the current one, so the hint names
/// `connection` and its saved `host` and says to copy that connection's token
/// into FABRIC_TOKEN, set FABRIC_HOST to `host`, and delete the token line.
/// The token value itself is never part of the hint. Every other error is
/// returned as it is.
pub fn add_no_keyring_migration_hint(
    error: anyhow::Error,
    config_file: &std::path::Path,
    connection: &str,
    host: &str,
) -> anyhow::Error {
    if comes_from_unreachable_keyring(&error) {
        let connection = crate::client::sanitize_whole(connection);
        let host = crate::client::sanitize_whole(host);
        error.context(format!(
            "{NO_KEYRING}, so the plaintext token of connection '{connection}' saved in {} can't be moved into one; \
             to run commands as '{connection}' without the keyring, copy that connection's `token` value into \
             FABRIC_TOKEN, set FABRIC_HOST to {host}, and delete that `token` line from the file",
            config_file.display()
        ))
    } else {
        error
    }
}

/// Whether any cause in `error` is a keyring error that
/// [`is_unreachable_keyring`] accepts.
pub(crate) fn comes_from_unreachable_keyring(error: &anyhow::Error) -> bool {
    error
        .chain()
        .filter_map(|cause| cause.downcast_ref::<keyring::Error>())
        .any(is_unreachable_keyring)
}

/// The error keyring gives on a Mac with no default keychain, for tests of
/// what happens when no keyring can be reached.
#[cfg(all(test, target_os = "macos"))]
pub(crate) fn unreachable_keyring_error() -> keyring::Error {
    keyring::Error::PlatformFailure(Box::new(security_framework::base::Error::from_code(-25307)))
}

/// The error keyring gives on Linux with no D-Bus session, for tests of what
/// happens when no keyring can be reached.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn unreachable_keyring_error() -> keyring::Error {
    keyring::Error::PlatformFailure(Box::new(secret_service::Error::Unavailable))
}

/// D-Bus error name the message bus answers with when no program provides,
/// or can be started to provide, the Secret Service.
#[cfg(target_os = "linux")]
const SERVICE_UNKNOWN: &str = "org.freedesktop.DBus.Error.ServiceUnknown";

/// Whether `error` says the Secret Service itself could not be reached:
/// either there is no D-Bus session to connect to (`Unavailable`), or the
/// session's message bus answered `org.freedesktop.DBus.Error.ServiceUnknown`
/// because nothing provides the Secret Service. Any other D-Bus failure,
/// such as a running keyring refusing access, is not.
#[cfg(target_os = "linux")]
fn is_unreachable_keyring(error: &keyring::Error) -> bool {
    let keyring::Error::PlatformFailure(cause) = error else {
        return false;
    };
    match cause.downcast_ref::<secret_service::Error>() {
        Some(secret_service::Error::Unavailable) => true,
        Some(secret_service::Error::Zbus(error)) => is_service_unknown(error),
        Some(secret_service::Error::ZbusFdo(error)) => is_fdo_service_unknown(error),
        _ => false,
    }
}

/// Whether a zbus `error` is the message bus's ServiceUnknown reply, either
/// as a raw method error or wrapped as a standard D-Bus error.
#[cfg(target_os = "linux")]
fn is_service_unknown(error: &zbus::Error) -> bool {
    match error {
        zbus::Error::MethodError(name, _, _) => name.as_str() == SERVICE_UNKNOWN,
        zbus::Error::FDO(error) => is_fdo_service_unknown(error),
        _ => false,
    }
}

/// Whether a standard D-Bus `error` is the message bus's ServiceUnknown reply.
#[cfg(target_os = "linux")]
fn is_fdo_service_unknown(error: &zbus::fdo::Error) -> bool {
    match error {
        zbus::fdo::Error::ServiceUnknown(_) => true,
        zbus::fdo::Error::ZBus(error) => is_service_unknown(error),
        _ => false,
    }
}

/// Keychain result codes for no keychain to use at all: none is available
/// (`errSecNotAvailable`), the one asked for does not exist
/// (`errSecNoSuchKeychain`), or there is no default keychain
/// (`errSecNoDefaultKeychain`), as in a CI job or a session with no login
/// keychain.
#[cfg(target_os = "macos")]
const NO_KEYCHAIN_CODES: [i32; 3] = [-25291, -25294, -25307];

/// Whether `error` says no macOS keychain could be reached. keyring reports
/// `errSecNoDefaultKeychain` as a platform failure and the other two codes as
/// no storage access, each wrapping the Keychain error. A locked keychain or
/// a dismissed unlock prompt is not.
#[cfg(target_os = "macos")]
fn is_unreachable_keyring(error: &keyring::Error) -> bool {
    let (keyring::Error::PlatformFailure(cause) | keyring::Error::NoStorageAccess(cause)) = error else {
        return false;
    };
    cause
        .downcast_ref::<security_framework::base::Error>()
        .is_some_and(|error| NO_KEYCHAIN_CODES.contains(&error.code()))
}

/// The hint never applies to Windows Credential Manager errors.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn is_unreachable_keyring(_error: &keyring::Error) -> bool {
    false
}

impl CredentialStore for OsCredentialStore {
    fn product(&self) -> Product {
        self.product
    }

    fn get_token(
        &self,
        connection: &str,
    ) -> Result<Option<String>> {
        match self
            .entry(connection)?
            .get_password()
        {
            Ok(token) => Ok(Some(token)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(error) => Err(error).with_context(|| format!("read connection '{connection}' token from OS keyring")),
        }
    }

    fn set_token(
        &self,
        connection: &str,
        token: &str,
    ) -> Result<()> {
        self.entry(connection)?
            .set_password(token)
            .with_context(|| format!("store connection '{connection}' token in OS keyring"))
    }

    fn delete_token(
        &self,
        connection: &str,
    ) -> Result<()> {
        match self
            .entry(connection)?
            .delete_credential()
        {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(error) => Err(error).with_context(|| format!("delete connection '{connection}' token from OS keyring")),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, sync::Mutex};

    use super::*;

    #[derive(Default)]
    struct MemoryStore(Mutex<HashMap<String, String>>);

    impl CredentialStore for MemoryStore {
        fn product(&self) -> Product {
            Product::AgentGateway
        }

        fn get_token(
            &self,
            connection: &str,
        ) -> Result<Option<String>> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .get(connection)
                .cloned())
        }

        fn set_token(
            &self,
            connection: &str,
            token: &str,
        ) -> Result<()> {
            self.0
                .lock()
                .unwrap()
                .insert(connection.to_owned(), token.to_owned());
            Ok(())
        }

        fn delete_token(
            &self,
            connection: &str,
        ) -> Result<()> {
            self.0
                .lock()
                .unwrap()
                .remove(connection);
            Ok(())
        }
    }

    #[test]
    fn a_bound_host_is_kept_apart_from_the_token() {
        let store = MemoryStore::default();
        store
            .set_token("prod", "token-1")
            .unwrap();
        assert_eq!(
            store
                .get_bound_host("prod")
                .unwrap(),
            None
        );
        store
            .set_bound_host("prod", "https://gateway.example.com")
            .unwrap();
        assert_eq!(
            store
                .get_bound_host("prod")
                .unwrap()
                .as_deref(),
            Some("https://gateway.example.com")
        );
        assert_eq!(
            store
                .get_token("prod")
                .unwrap()
                .as_deref(),
            Some("token-1")
        );
        store
            .delete_bound_host("prod")
            .unwrap();
        assert_eq!(
            store
                .get_bound_host("prod")
                .unwrap(),
            None
        );
        assert!(
            store
                .get_token("prod")
                .unwrap()
                .is_some()
        );
    }

    fn store_failure(cause: keyring::Error) -> anyhow::Error {
        anyhow::Error::new(cause)
            .context("store connection 'default' token in OS keyring")
            .context("log in")
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_unreachable_secret_service_suggests_the_host_and_token_variables() {
        let unreachable = keyring::Error::PlatformFailure(Box::new(secret_service::Error::Unavailable));

        let text = format!("{:#}", add_no_keyring_hint(store_failure(unreachable)));

        assert!(text.contains("set FABRIC_HOST and FABRIC_TOKEN"), "{text}");
        assert!(text.contains("store connection 'default' token in OS keyring"), "{text}");
    }

    /// A D-Bus error reply named `name`, as the message bus sends it back.
    #[cfg(target_os = "linux")]
    fn method_error(name: &str) -> zbus::Error {
        let call = zbus::message::Message::method("/org/freedesktop/secrets", "OpenSession")
            .unwrap()
            .build(&())
            .unwrap();
        let reply = zbus::message::Message::method_error(&call, name)
            .unwrap()
            .build(&("no such service",))
            .unwrap();
        zbus::Error::from(reply)
    }

    #[cfg(target_os = "linux")]
    fn platform_failure(cause: secret_service::Error) -> keyring::Error {
        keyring::Error::PlatformFailure(Box::new(cause))
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_secret_service_the_bus_does_not_know_suggests_the_host_and_token_variables() {
        for cause in [
            secret_service::Error::Zbus(method_error(SERVICE_UNKNOWN)),
            secret_service::Error::Zbus(zbus::Error::FDO(Box::new(zbus::fdo::Error::ServiceUnknown(
                "no such service".to_owned(),
            )))),
            secret_service::Error::ZbusFdo(zbus::fdo::Error::ServiceUnknown("no such service".to_owned())),
        ] {
            let text = format!("{:#}", add_no_keyring_hint(store_failure(platform_failure(cause))));
            assert!(text.contains("set FABRIC_HOST and FABRIC_TOKEN"), "{text}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_secret_service_that_answered_gets_no_hint() {
        for cause in [
            keyring::Error::NoStorageAccess(Box::new(secret_service::Error::Prompt)),
            keyring::Error::NoStorageAccess(Box::new(secret_service::Error::Locked)),
            platform_failure(secret_service::Error::Crypto("bad padding")),
            platform_failure(secret_service::Error::Zbus(method_error("org.freedesktop.DBus.Error.AccessDenied"))),
            platform_failure(secret_service::Error::ZbusFdo(zbus::fdo::Error::AccessDenied("not allowed".to_owned()))),
            platform_failure(secret_service::Error::Zbus(zbus::Error::Failure("broken reply".to_owned()))),
        ] {
            let text = format!("{:#}", add_no_keyring_hint(store_failure(cause)));
            assert!(!text.contains("FABRIC_TOKEN"), "{text}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_failed_token_migration_names_the_connection_and_its_host() {
        let config_file = std::path::Path::new("/home/ops/.config/fabric/config.toml");
        let error = anyhow::Error::new(platform_failure(secret_service::Error::Unavailable))
            .context("migrate connection 'prod' token to OS keyring");

        let text = format!("{:#}", add_no_keyring_migration_hint(error, config_file, "prod", "https://prod.example"));

        assert!(
            text.contains("plaintext token of connection 'prod' saved in /home/ops/.config/fabric/config.toml"),
            "{text}"
        );
        assert!(text.contains("to run commands as 'prod' without the keyring"), "{text}");
        assert!(text.contains("copy that connection's `token` value into FABRIC_TOKEN"), "{text}");
        assert!(text.contains("set FABRIC_HOST to https://prod.example,"), "{text}");
        assert!(text.contains("migrate connection 'prod' token to OS keyring"), "{text}");
    }

    #[test]
    fn a_failed_token_migration_from_outside_the_keyring_gets_no_hint() {
        let error = anyhow::anyhow!("permission denied");

        let text = format!(
            "{:#}",
            add_no_keyring_migration_hint(
                error,
                std::path::Path::new("/home/ops/.config/fabric/config.toml"),
                "prod",
                "https://prod.example"
            )
        );

        assert_eq!(text, "permission denied");
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn a_platform_keyring_failure_gets_no_hint_outside_linux() {
        for cause in [
            keyring::Error::PlatformFailure("User canceled the operation.".into()),
            keyring::Error::NoStorageAccess("locked".into()),
        ] {
            let text = format!("{:#}", add_no_keyring_hint(store_failure(cause)));
            assert!(!text.contains("FABRIC_TOKEN"), "{text}");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_mac_with_no_keychain_suggests_the_host_and_token_variables() {
        use security_framework::base::Error as KeychainError;
        for cause in [
            keyring::Error::PlatformFailure(Box::new(KeychainError::from_code(-25307))),
            keyring::Error::NoStorageAccess(Box::new(KeychainError::from_code(-25291))),
            keyring::Error::NoStorageAccess(Box::new(KeychainError::from_code(-25294))),
        ] {
            let text = format!("{:#}", add_no_keyring_hint(store_failure(cause)));
            assert!(text.starts_with("no macOS keychain can be reached here"), "{text}");
            assert!(text.contains("set FABRIC_HOST and FABRIC_TOKEN"), "{text}");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_keychain_that_answered_gets_no_hint() {
        use security_framework::base::Error as KeychainError;
        for cause in [
            // errSecUserCanceled and errSecInteractionNotAllowed: the keychain is there.
            keyring::Error::PlatformFailure(Box::new(KeychainError::from_code(-128))),
            keyring::Error::PlatformFailure(Box::new(KeychainError::from_code(-25308))),
            // errSecReadOnly
            keyring::Error::NoStorageAccess(Box::new(KeychainError::from_code(-25292))),
        ] {
            let text = format!("{:#}", add_no_keyring_hint(store_failure(cause)));
            assert!(!text.contains("FABRIC_TOKEN"), "{text}");
        }
    }

    #[test]
    fn a_left_keyring_entry_is_named_with_its_service_and_both_accounts() {
        let error = anyhow::anyhow!("Platform secure storage failure: no keychain\u{1b}[2J")
            .context("delete connection 'prod' token from OS keyring");

        let text = keyring_entries_left_warning(Product::AgentStream, "prod", &error);

        assert!(text.starts_with("warning: 'prod' was removed from the config file"), "{text}");
        assert!(text.contains("from the OS keyring (Platform secure storage failure: no keychain"), "{text}");
        assert!(!text.contains("delete connection"), "{text}");
        assert!(text.contains("service 'affinidi-trust-fabric-cli/agent-stream'"), "{text}");
        assert!(text.contains("accounts 'prod' and 'prod#bound-host'"), "{text}");
        assert!(!text.contains('\u{1b}'), "{text}");
        assert!(
            keyring_entries_left_warning(Product::AgentGateway, "prod", &error)
                .contains("service 'affinidi-trust-fabric-cli' "),
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn a_quote_in_a_connection_name_stays_inside_the_suggested_command() {
        let error = anyhow::anyhow!("no keychain");

        let text = keyring_entries_left_warning(Product::AgentStream, "o'x; touch pwned", &error);

        assert!(text.contains(r"'o'\''x; touch pwned'"), "{text}");
        assert!(text.contains(r"'o'\''x; touch pwned#bound-host'"), "{text}");
        let command = &text[text
            .find("for example")
            .expect("a command")..];
        assert!(!command.contains("'o'x;"), "{text}");
    }

    #[test]
    fn a_connection_name_cleaned_for_the_terminal_gets_no_example_command() {
        let error = anyhow::anyhow!("no keychain");

        let text = keyring_entries_left_warning(Product::AgentStream, "prod\u{1b}[2J", &error);

        assert!(!text.contains("for example"), "{text}");
        assert!(!text.contains('\u{1b}'), "{text}");
        assert!(text.contains("service 'affinidi-trust-fabric-cli/agent-stream'"), "{text}");
    }

    #[test]
    fn an_error_from_outside_the_keyring_gets_no_hint() {
        let error = anyhow::anyhow!("gateway returned 401 Unauthorized");

        assert_eq!(format!("{:#}", add_no_keyring_hint(error)), "gateway returned 401 Unauthorized");
    }

    #[cfg(feature = "agent-stream")]
    #[test]
    fn the_agent_stream_store_uses_its_own_keyring_service() {
        assert_eq!(OsCredentialStore::new().service, "affinidi-trust-fabric-cli");
        assert_eq!(OsCredentialStore::agent_stream().service, "affinidi-trust-fabric-cli/agent-stream");
    }

    #[test]
    #[ignore = "writes a temporary credential to the operating system keyring"]
    fn os_keyring_round_trip() {
        let store = OsCredentialStore::new();
        let connection = format!("test-{}", std::process::id());
        store
            .delete_token(&connection)
            .unwrap();
        store
            .set_token(&connection, "temporary-test-token")
            .unwrap();
        assert_eq!(
            store
                .get_token(&connection)
                .unwrap()
                .as_deref(),
            Some("temporary-test-token")
        );
        store
            .delete_token(&connection)
            .unwrap();
        assert!(
            store
                .get_token(&connection)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn each_os_store_names_the_product_whose_connections_it_keeps() {
        assert_eq!(OsCredentialStore::new().product(), Product::AgentGateway);
        #[cfg(feature = "agent-stream")]
        assert_eq!(OsCredentialStore::agent_stream().product(), Product::AgentStream);
    }
}
