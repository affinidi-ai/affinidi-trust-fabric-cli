use super::*;
use crate::commands::{agent_stream_read_back, hidden_fields_note};

/// The placeholder as it reads in a JSON document.
pub(crate) const PUT_BACK: &str = INTEGRATION_CREDENTIAL_PLACEHOLDER;

/// The places the put-back note names whose value is `read_back`.
fn places(
    hidden: &HiddenIntegrationCredentials,
    read_back: ReadBack,
) -> Vec<String> {
    hidden
        .put_back
        .iter()
        .filter(|put_back| put_back.read_back == read_back)
        .map(PutBack::place)
        .collect()
}

/// Whether Agent Stream answers every masked value as it is stored.
fn all_returned(hidden: &HiddenIntegrationCredentials) -> bool {
    hidden
        .put_back
        .iter()
        .all(|put_back| put_back.read_back == ReadBack::Returned)
}

/// Hides the credentials of one integration with `configuration` and
/// returns what is left of it, with what was hidden.
fn hide_configuration(configuration: Value) -> (Value, HiddenIntegrationCredentials) {
    let mut value = json!({"configuration": configuration});
    let hidden = hide_integration_credentials(&mut value);
    (value["configuration"].take(), hidden)
}

#[test]
fn top_level_credentials_are_removed_and_nested_ones_masked_each_named_once() {
    let mut value = json!([
        {"id": "in-1", "configuration": {
            "smtp_host": "smtp.example.com",
            "smtp_password": "hunter2",
            "signing_secret": "0123456789abcdef0123456789abcdef",
            "url": "https://hooks.slack.com/services/T0/B0/x",
            "headers": {"Authorization": "Bearer abc", "Content-Type": "application/json"},
            "vendor": {"provider": {"API_KEY": "k-1", "region": "eu"}},
            "brokers": [{"host": "kafka-1", "sasl_password": "p-1"}],
            "routes": [[{"headers": {"X-Token": "t-1", "Accept": "*/*"}}]]
        }},
        {"id": "in-2", "configuration": {"smtp_password": "other", "vendor": {"provider": {"API_KEY": "k-2"}}}},
        {"id": "in-3", "configuration": {
            "headers": {"X-Custom": {"token": "t-3", "region": "eu"}, "X-List": [{"api_key": "k-3"}], "X-Session": "s-3"},
            "pinned_destination": {"url": "kafka-1:9092"},
            "smtp_password_secret_id": "smtp-secret",
            "options": {
                "pinned_destination": {"password": "p-3"},
                "foo_secret_id": {"token": "t-4"},
                "bar_secret_id": "bar-secret",
                "headers": {"X-Api-Key": "k-4", "Accept": "*/*", "X-Meta": {"secret": "s-4"}}
            }
        }}
    ]);

    let hidden = hide_integration_credentials(&mut value);

    assert_eq!(
        value,
        json!([
            {"id": "in-1", "configuration": {
                "smtp_host": "smtp.example.com",
                "headers": {"Content-Type": "application/json"},
                "vendor": {"provider": {"API_KEY": PUT_BACK, "region": "eu"}},
                "brokers": [{"host": "kafka-1", "sasl_password": PUT_BACK}],
                "routes": [[{"headers": {"X-Token": PUT_BACK, "Accept": "*/*"}}]]
            }},
            {"id": "in-2", "configuration": {"vendor": {"provider": {"API_KEY": PUT_BACK}}}},
            {"id": "in-3", "configuration": {
                "headers": {"X-Custom": {"token": PUT_BACK, "region": "eu"}, "X-List": [{"api_key": PUT_BACK}]},
                "pinned_destination": {"url": "kafka-1:9092"},
                "smtp_password_secret_id": "smtp-secret",
                "options": {
                    "pinned_destination": {"password": PUT_BACK},
                    "foo_secret_id": {"token": PUT_BACK},
                    "bar_secret_id": "bar-secret",
                    "headers": {"X-Api-Key": PUT_BACK, "Accept": "*/*", "X-Meta": {"secret": PUT_BACK}}
                }
            }}
        ])
    );
    assert_eq!(
        (hidden.removed.clone(), hidden.masked.clone(), places(&hidden, ReadBack::Returned)),
        (
            vec![
                "configuration.headers.Authorization".to_owned(),
                "configuration.signing_secret".to_owned(),
                "configuration.smtp_password".to_owned(),
                "configuration.url".to_owned(),
                "configuration.headers.X-Session".to_owned(),
            ],
            vec![
                "configuration.brokers.sasl_password".to_owned(),
                "configuration.routes.headers.X-Token".to_owned(),
                "configuration.vendor.provider.API_KEY".to_owned(),
                "configuration.headers.X-Custom.token".to_owned(),
                "configuration.headers.X-List.api_key".to_owned(),
                "configuration.options.headers.X-Api-Key".to_owned(),
                "configuration.options.headers.X-Meta.secret".to_owned(),
                "configuration.options.foo_secret_id.token".to_owned(),
                "configuration.options.pinned_destination.password".to_owned(),
            ],
            vec![
                "'configuration.brokers.sasl_password' of in-1".to_owned(),
                "'configuration.routes.headers.X-Token' of in-1".to_owned(),
                "'configuration.vendor.provider.API_KEY' of in-1".to_owned(),
                "'configuration.vendor.provider.API_KEY' of in-2".to_owned(),
                "'configuration.headers.X-Custom.token' of in-3".to_owned(),
                "'configuration.headers.X-List.api_key' of in-3".to_owned(),
                "'configuration.options.headers.X-Api-Key' of in-3".to_owned(),
                "'configuration.options.headers.X-Meta.secret' of in-3".to_owned(),
                "'configuration.options.foo_secret_id.token' of in-3".to_owned(),
                "'configuration.options.pinned_destination.password' of in-3".to_owned(),
            ],
        )
    );
    assert!(all_returned(&hidden), "{hidden:?}");
}

#[test]
fn only_the_exact_reference_pin_and_headers_keys_are_treated_as_agent_stream_reads_them() {
    let mut value = json!({"id": "in-1", "configuration": {
        "PINNED_DESTINATION": {"password": "p-1", "url": "kafka-1:9092"},
        "Pinned_Destination": {"token": "t-1"},
        "Headers_Secret_Id": {"X-Auth-Token": "token-key"},
        "HEADERS": {"Authorization": "Bearer abc", "Accept": "*/*"}
    }});

    let hidden = hide_integration_credentials(&mut value);

    assert_eq!(
        value,
        json!({"id": "in-1", "configuration": {
            "PINNED_DESTINATION": {"password": PUT_BACK, "url": PUT_BACK},
            "Pinned_Destination": {"token": PUT_BACK},
            "Headers_Secret_Id": {"X-Auth-Token": PUT_BACK},
            "HEADERS": {"Authorization": PUT_BACK, "Accept": "*/*"}
        }})
    );
    assert!(hidden.removed.is_empty(), "{hidden:?}");
    assert_eq!(places(&hidden, ReadBack::InSecrets), ["'configuration.HEADERS.Authorization'"]);
    assert_eq!(
        places(&hidden, ReadBack::Returned),
        [
            "'configuration.Headers_Secret_Id.X-Auth-Token'",
            "'configuration.PINNED_DESTINATION.password'",
            "'configuration.PINNED_DESTINATION.url'",
            "'configuration.Pinned_Destination.token'",
        ]
    );
}

#[test]
fn a_secret_looking_value_agent_stream_would_not_keep_gets_the_placeholder_at_any_depth() {
    let mut value = json!({"id": "in-1", "configuration": {
        "private_key_pem": "-----BEGIN PRIVATE KEY-----",
        "passphrase": "open-sesame",
        "smtp_pass": "hunter2",
        "dsn": "postgres://app:hunter2@db.example.com:5432/app",
        "brokers": ["amqp://mq:s3cret@mq-1:5672", "amqp://mq-2:5672"],
        "redis_url": 6379,
        "smtp_password": "hunter3",
        "tls": {
            "private_key_pem": "-----BEGIN PRIVATE KEY-----",
            "passphrase": "open-sesame",
            "authorization": "Basic YWxhZGRpbjpvcGVu",
            "client_credential": "c-1",
            "db_passwd": "p-1",
            "PWD": "p-2",
            "callback": "https://token@hooks.example.com/in"
        },
        "headers": {"X-Upstream": "https://u:p@upstream.example.com", "Accept": "*/*"}
    }});

    let hidden = hide_integration_credentials(&mut value);

    assert_eq!(
        value,
        json!({"id": "in-1", "configuration": {
            "private_key_pem": PUT_BACK,
            "passphrase": PUT_BACK,
            "smtp_pass": PUT_BACK,
            "dsn": PUT_BACK,
            "brokers": [PUT_BACK, "amqp://mq-2:5672"],
            "tls": {
                "private_key_pem": PUT_BACK,
                "passphrase": PUT_BACK,
                "authorization": PUT_BACK,
                "client_credential": PUT_BACK,
                "db_passwd": PUT_BACK,
                "PWD": PUT_BACK,
                "callback": PUT_BACK
            },
            "headers": {"X-Upstream": PUT_BACK, "Accept": "*/*"}
        }})
    );
    assert_eq!(hidden.removed, ["configuration.redis_url", "configuration.smtp_password"]);
    assert_eq!(hidden.masked.len(), 13, "{hidden:?}");
    assert!(
        hidden
            .masked
            .contains(&"configuration.brokers".to_owned()),
        "{hidden:?}"
    );
}

#[test]
fn a_value_that_only_resembles_a_secret_url_or_key_is_kept() {
    let configuration = json!({
        "bypass": true,
        "compass_heading": "north",
        "broker_url": "amqp://${MQ_USER}:${MQ_PASSWORD}@mq-1:5672",
        "endpoint": "https://hooks.example.com/in?to=ops@example.com",
        "mailto": "mailto:ops@example.com",
        "contact": "ops@example.com",
        "proxy": "http://:@proxy.example.com:3128",
        "tls": {"passphrase": "${TLS_PASSPHRASE}", "private_key_pem": "", "certificate_pem": "-----BEGIN CERTIFICATE-----", "ca_pem": "-----BEGIN CERTIFICATE-----"},
        "public_key": "ssh-ed25519 AAAA",
        "public_key_pem": "-----BEGIN PUBLIC KEY-----",
        "publicKey": "pk-0",
        "publicKeys": ["pk-1"],
        "partition_key": "user_id",
        "partition_key_v2": "tenant_id",
        "partition_key2": "region",
        "public_key2": "ssh-ed25519 AAAB",
        "prompt_cache_key": "agent-1",
        "keyword": "deploy",
        "monkey": "george",
        "key_id": "kid-1",
        "auth_type": "sasl",
        "certificate_pem": "-----BEGIN CERTIFICATE-----",
        "http2": "enabled",
        "s3": "bucket-1",
        "ipv4": "10.0.0.1",
        "sha256": "9f86d081"
    });
    let mut value = json!({"id": "in-1", "configuration": configuration});

    let hidden = hide_integration_credentials(&mut value);

    assert_eq!(hidden, HiddenIntegrationCredentials::default());
    assert_eq!(value["configuration"], configuration);
}

#[test]
fn a_top_level_headers_that_is_not_an_object_gets_the_placeholder() {
    for headers in [json!("Authorization: Bearer abc"), json!(["Authorization: Bearer abc"]), json!(42)] {
        let mut value = json!({"configuration": {"headers": headers}});

        let hidden = hide_integration_credentials(&mut value);

        assert_eq!(value, json!({"configuration": {"headers": PUT_BACK}}), "{headers}");
        assert_eq!(hidden.masked, ["configuration.headers"], "{headers}");
        assert_eq!(places(&hidden, ReadBack::EnterAgain), ["'configuration.headers'"], "{headers}");
        assert!(hidden.removed.is_empty(), "{headers}");
    }
    for headers in [json!(""), json!(null), json!("${HEADERS}")] {
        let mut value = json!({"configuration": {"headers": headers}});

        assert_eq!(hide_integration_credentials(&mut value), HiddenIntegrationCredentials::default());
        assert_eq!(value, json!({"configuration": {"headers": headers}}));
    }
}

#[test]
fn secret_looking_key_names_and_their_plurals_get_the_placeholder() {
    let (configuration, hidden) = hide_configuration(json!({
        "key": "k-0",
        "signing_key": "k-1",
        "hmac_key": "k-2",
        "encryption-key": "k-3",
        "tls_key": "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----",
        "client_key": "k-4",
        "signingKey": "k-5",
        "tokens": ["t"],
        "secrets": ["s-1", "${SECRET}"],
        "passwords": ["p-1"],
        "api_keys": ["a-1", "a-2"],
        "apikeys": "a-3",
        "bearer": "b-1",
        "jwt": "eyJhbGciOiJIUzI1NiJ9",
        "auth": "user:pass",
        "cookie": "session=1",
        "connection_string": "Server=db;User Id=app",
        "nested": {"Cookies": ["c-1"], "SIGNING_KEYS": [["k-6"], {"kid": "k-7", "k": "k-8"}]},
        "passphrases": ["p-2"],
        "keys": ["k-8"],
        "pass": "p-3",
        "primaryKey": "k-9",
        "hash_key": "k-10",
        "message_key": "k-11",
        "object_key": "k-12",
        "lookup_key": "k-13",
        "HMACKey": "k-14",
        "TLSKey": "k-15",
        "SSHKey": "k-16",
        "AESKey": "k-17",
        "jwt_secret_base64": "c2VjcmV0",
        "signing_key_v2": "k-18",
        "hmac_key_hex": "0a1b",
        "token_2": "t-3",
        "public_key_passphrase": "p-4",
        "public_jwt": "eyJ0",
        "key1": "k-19",
        "key2": "k-20",
        "password2": "p-5",
        "apiKey2": "a-4",
        "secret1": "s-2"
    }));

    assert_eq!(
        configuration,
        json!({
            "key": PUT_BACK,
            "signing_key": PUT_BACK,
            "hmac_key": PUT_BACK,
            "encryption-key": PUT_BACK,
            "tls_key": PUT_BACK,
            "client_key": PUT_BACK,
            "signingKey": PUT_BACK,
            "tokens": [PUT_BACK],
            "secrets": [PUT_BACK, "${SECRET}"],
            "passwords": [PUT_BACK],
            "api_keys": [PUT_BACK, PUT_BACK],
            "apikeys": PUT_BACK,
            "bearer": PUT_BACK,
            "jwt": PUT_BACK,
            "auth": PUT_BACK,
            "cookie": PUT_BACK,
            "connection_string": PUT_BACK,
            "nested": {"Cookies": [PUT_BACK], "SIGNING_KEYS": [[PUT_BACK], {"kid": "k-7", "k": PUT_BACK}]},
            "passphrases": [PUT_BACK],
            "keys": [PUT_BACK],
            "pass": PUT_BACK,
            "primaryKey": PUT_BACK,
            "hash_key": PUT_BACK,
            "message_key": PUT_BACK,
            "object_key": PUT_BACK,
            "lookup_key": PUT_BACK,
            "HMACKey": PUT_BACK,
            "TLSKey": PUT_BACK,
            "SSHKey": PUT_BACK,
            "AESKey": PUT_BACK,
            "jwt_secret_base64": PUT_BACK,
            "signing_key_v2": PUT_BACK,
            "hmac_key_hex": PUT_BACK,
            "token_2": PUT_BACK,
            "public_key_passphrase": PUT_BACK,
            "public_jwt": PUT_BACK,
            "key1": PUT_BACK,
            "key2": PUT_BACK,
            "password2": PUT_BACK,
            "apiKey2": PUT_BACK,
            "secret1": PUT_BACK
        })
    );
    assert!(hidden.removed.is_empty(), "{hidden:?}");
    assert!(all_returned(&hidden), "{hidden:?}");
}

#[test]
fn key_parts_split_an_acronym_before_a_word_and_meaningful_parts_drop_how_the_value_is_written() {
    assert_eq!(key_parts("HMACKey"), ["hmac", "key"]);
    assert_eq!(key_parts("signingKeyV2"), ["signing", "key", "v2"]);
    assert_eq!(key_parts("SIGNING_KEYS"), ["signing", "keys"]);
    assert_eq!(key_parts("X-Api-Key"), ["x", "api", "key"]);
    assert_eq!(meaningful_key_parts("signing_key_v2"), ["signing", "key"]);
    assert_eq!(meaningful_key_parts("jwt_secret_base64_2"), ["jwt", "secret"]);
    assert_eq!(meaningful_key_parts("private_key_pem"), ["private", "key"]);
    assert_eq!(meaningful_key_parts("v2"), ["v2"]);
    assert_eq!(meaningful_key_parts("version"), ["version"]);
    assert_eq!(meaningful_key_parts("apiKey2"), ["api", "key"]);
    assert_eq!(meaningful_key_parts("signing_key2_hex"), ["signing", "key"]);
    assert_eq!(meaningful_key_parts("base64"), ["base64"]);
    assert_eq!(meaningful_key_parts("sha256"), ["sha"]);
}

#[test]
fn a_secret_shaped_value_gets_the_placeholder_under_any_key() {
    let values = [
        "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----",
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        "-----BEGIN PGP PRIVATE KEY BLOCK-----",
        "Bearer eyJhbGciOiJIUzI1NiJ9",
        "basic YWxhZGRpbjpvcGVu",
        "Server=db;User Id=app;Password=hunter2",
        "Data Source=db; PWD = hunter2",
        "host=db user=app password=hunter2",
        "host=db\tuser=app\npassword = hunter2",
        "jdbc:sqlserver://db:1433;user=app;password=hunter2",
        "DefaultEndpointsProtocol=https;AccountName=app;AccountKey=abc==;EndpointSuffix=core.windows.net",
        "Endpoint=sb://ns.servicebus.windows.net/;SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey=abc=",
        "host=db user=app sslmode=verify-full sslpassword=hunter2",
        "BlobEndpoint=https://a.blob.core.windows.net/;SharedAccessSignature=sv=2020-08-04&ss=b&sig=abc%3D",
        "Endpoint=sb://ns.servicebus.windows.net/;SharedAccessSignature=SharedAccessSignature sr=x&sig=abc&se=1&skn=n",
        "https://hooks.example.com/in?token=abc",
        "https://store.example.com/blob?sv=2024&sig=abc%3D",
        "https://hooks.example.com/in?user=app&password=hunter2#top",
        "https://hooks.example.com/in?client_secret=abc",
        "https://maps.example.com/v1?key=abc",
        "redis0:6380,password=hunter2,ssl=True",
        "Authorization: Bearer sk_live_abc",
        "X-Api-Key: sk_live_abc",
        "X-Api-Key: 12345",
        "Authorization:Bearer sk_live_abc",
        "Accept: */*\nX-Auth-Token:abc",
        "X-Auth-Token:12345abc",
        "Authorization:abc",
        "Authorization:token ghp_abc",
        "Authorization:Digest abc",
        "Proxy-Authorization:abc",
        "Cookie:sid=abc",
        "apikey:abc",
        "API-KEY:abc",
        "x-api-key:abc",
    ];
    for text in values {
        let (configuration, hidden) =
            hide_configuration(json!({"material": text, "options": {"list": [text], "headers": {"X-Upstream": text}}}));

        assert_eq!(
            configuration,
            json!({"material": PUT_BACK, "options": {"list": [PUT_BACK], "headers": {"X-Upstream": PUT_BACK}}}),
            "{text}"
        );
        assert_eq!(hidden.masked.len(), 3, "{text}: {hidden:?}");
    }
}

#[test]
fn a_url_whose_user_info_holds_a_slash_or_hash_or_sits_after_jdbc_or_no_scheme_gets_the_placeholder() {
    let values = [
        "postgres://app:ab/cd@db",
        "postgres://app:ab/cd@db:5432/app?sslmode=require",
        "redis://:p#w@h",
        "jdbc:postgresql://u:p@h/db",
        "JDBC:mysql://u:p@h:3306/db",
        "app:hunter2@db.example.com:5432/app",
        "u:p@h",
    ];
    for text in values {
        let (configuration, hidden) = hide_configuration(json!({"dsn": text}));

        assert_eq!(configuration, json!({"dsn": PUT_BACK}), "{text}");
        assert_eq!(hidden.masked, ["configuration.dsn"], "{text}");
    }
}

#[test]
fn a_login_name_address_or_path_that_only_resembles_user_info_is_kept() {
    let configuration = json!({
        "repository": "ssh://git@git.example.com/org/repo.git",
        "mirror": "git+ssh://git@git.example.com:2222/org/repo.git",
        "scp_style": "git@github.com:org/repo.git",
        "contact": "ops@example.com",
        "mailto": "mailto:ops@example.com",
        "registry": "https://registry.example.com:4873/@scope/pkg",
        "endpoint": "https://hooks.example.com/in?to=ops@example.com&page=2",
        "broker_url": "jdbc:postgresql://${DB_USER}:${DB_PASSWORD}@db/app",
        "dsn": "Server=db;Password=${DB_PASSWORD}",
        "libpq": "host=db user=app password=${DB_PASSWORD} sslmode=require",
        "storage": "DefaultEndpointsProtocol=https;AccountName=app;EndpointSuffix=core.windows.net",
        "bus": "Endpoint=sb://ns.servicebus.windows.net/;SharedAccessKeyName=RootManageSharedAccessKey",
        "sql": "Server=db;User Id=app;Database=orders",
        "note": "Bearer ${TOKEN}",
        "plan": "basic",
        "query": "https://hooks.example.com/in?token=${TOKEN}&sig=",
        "servers": "redis0:6380,redis1:6380,ssl=True,abortConnect=False",
        "list": "a,b,c",
        "placement": "region=eu,zone=a",
        "content_type": "Content-Type: application/json",
        "header": "X-Api-Key",
        "empty_header": "X-Api-Key:",
        "templated_header": "Authorization: Bearer ${TOKEN}",
        "time": "10:30",
        "brokers": "kafka-auth:9092",
        "broker_list": "kafka-auth:9092,kafka-auth-2:9092",
        "spaced_broker_list": "kafka-auth-1:9092, kafka-auth-2:9092",
        "session_store": "session-store:6379/0",
        "issuer": "auth-server:8443/realms/x",
        "pulsar_brokers": "pulsar://auth-broker:6650",
        "authorization_port": "authorization:8080",
        "templated_compact_header": "X-Api-Key:${KEY}",
        "host": "keycloak:8080",
        "smtp_host": "mail-auth:25",
        "topic": "session:events"
    });

    let (kept, hidden) = hide_configuration(configuration.clone());

    assert_eq!(hidden, HiddenIntegrationCredentials::default());
    assert_eq!(kept, configuration);
}

#[test]
fn a_number_under_a_credential_looking_key_is_masked_unless_a_count_word_comes_before_tokens_or_keys() {
    let (configuration, hidden) = hide_configuration(json!({
        "require_authorization": true,
        "smtp_pass": 123456,
        "db_pwd": 1234,
        "passphrase": 987654,
        "passwords": [1234, true],
        "max_tokens": 1000,
        "num_keys": 3,
        "maxOutputTokens": 4096,
        "keys": 987654,
        "api_keys": [12345678],
        "options": {"password": 1234, "api_key": [5678, true], "token": false, "maxTokens": 5, "total_keys": 2},
        "authorization": {"password": 1234}
    }));

    assert_eq!(
        configuration,
        json!({
            "require_authorization": true,
            "smtp_pass": PUT_BACK,
            "db_pwd": PUT_BACK,
            "passphrase": PUT_BACK,
            "passwords": [PUT_BACK, true],
            "max_tokens": 1000,
            "num_keys": 3,
            "maxOutputTokens": 4096,
            "keys": PUT_BACK,
            "api_keys": [PUT_BACK],
            "options": {"password": PUT_BACK, "api_key": [PUT_BACK, true], "token": false, "maxTokens": 5, "total_keys": 2},
            "authorization": {"password": PUT_BACK}
        })
    );
    assert_eq!(
        hidden.masked,
        [
            "configuration.db_pwd",
            "configuration.keys",
            "configuration.passphrase",
            "configuration.smtp_pass",
            "configuration.api_keys",
            "configuration.authorization.password",
            "configuration.options.password",
            "configuration.options.api_key",
            "configuration.passwords",
        ],
        "{hidden:?}"
    );
    let note = hidden
        .put_back_note()
        .unwrap_or_default();
    assert!(
        note.contains(
            "'configuration.authorization.password', 'configuration.options.password', \
             'configuration.options.api_key'"
        ),
        "{note}"
    );
}

#[test]
fn every_string_and_number_under_a_credential_looking_key_is_masked_apart_from_descriptions_and_references() {
    let (configuration, hidden) = hide_configuration(json!({
        "require_authorization": true,
        "authorization": {"token_secret_id": "token-ref", "type": "bearer", "token": "t-1"},
        "tokens": ["t-2", 3, false, null],
        "api_key": 42,
        "signing_secret": {"rotated": true},
        "x": {
            "api_key": {"header": "X-Key", "value": "sk_live_1"},
            "authorization": {"type": "basic", "value": "dXNlcjpwYXNz", "scheme": "Bearer abc"},
            "client_credential": {"value": "c-1", "enabled": true, "expires_at": null},
            "api_keys": [{"value": "a-1", "name": "primary"}],
            "auth": {"region": "eu", "port": 443, "nested": [{"Type": "hmac"}], "token": "${TOKEN}", "label": ""},
            "headers": {"Authorization": {"value": "abc", "type": "basic"}, "X-Api-Key": 5, "Accept": "*/*"}
        }
    }));

    assert_eq!(
        configuration,
        json!({
            "require_authorization": true,
            "authorization": {"token_secret_id": "token-ref", "type": "bearer", "token": PUT_BACK},
            "tokens": [PUT_BACK, PUT_BACK, false, null],
            "x": {
                "api_key": {"header": "X-Key", "value": PUT_BACK},
                "authorization": {"type": "basic", "value": PUT_BACK, "scheme": PUT_BACK},
                "client_credential": {"value": PUT_BACK, "enabled": true, "expires_at": null},
                "api_keys": [{"value": PUT_BACK, "name": "primary"}],
                "auth": {"region": "eu", "port": 443, "nested": [{"Type": "hmac"}], "token": "${TOKEN}", "label": ""},
                "headers": {"Authorization": {"value": PUT_BACK, "type": "basic"}, "X-Api-Key": PUT_BACK, "Accept": "*/*"}
            }
        })
    );
    assert_eq!(hidden.removed, ["configuration.api_key", "configuration.signing_secret"], "{hidden:?}");
    assert_eq!(
        hidden.masked,
        [
            "configuration.authorization.token",
            "configuration.tokens",
            "configuration.x.headers.X-Api-Key",
            "configuration.x.headers.Authorization.value",
            "configuration.x.api_key.value",
            "configuration.x.api_keys.value",
            "configuration.x.authorization.scheme",
            "configuration.x.authorization.value",
            "configuration.x.client_credential.value",
        ],
        "{hidden:?}"
    );
    assert!(all_returned(&hidden), "{hidden:?}");
    assert_eq!(
        agent_stream_read_back(&["configuration", "x", "headers", "Authorization", "value"]),
        ReadBack::Returned
    );
}

#[test]
fn a_credential_header_line_under_a_description_key_is_masked_and_a_header_name_alone_is_kept() {
    let (configuration, hidden) = hide_configuration(json!({
        "x": {
            "api_key": {"header": "Authorization: Bearer sk_live_abc"},
            "auth": {"header": "X-Api-Key: sk_live_abc"},
            "token": {"header": "X-Key", "header_name": "Authorization: ${TOKEN}"}
        }
    }));

    assert_eq!(
        configuration,
        json!({
            "x": {
                "api_key": {"header": PUT_BACK},
                "auth": {"header": PUT_BACK},
                "token": {"header": "X-Key", "header_name": "Authorization: ${TOKEN}"}
            }
        })
    );
    assert_eq!(hidden.masked, ["configuration.x.api_key.header", "configuration.x.auth.header"], "{hidden:?}");
}

#[test]
fn a_routing_key_is_masked_and_the_other_non_secret_qualifiers_are_kept() {
    let (configuration, hidden) = hide_configuration(json!({
        "routing_key": "R0123456789abcdef0123456789abcdef",
        "options": {"routingKey": "R0123456789abcdef0123456789abcdef"},
        "partition_key": "user_id",
        "ordering_key": "tenant",
        "sort_key": "created_at",
        "idempotency_key": "request_id"
    }));

    assert_eq!(
        configuration,
        json!({
            "routing_key": PUT_BACK,
            "options": {"routingKey": PUT_BACK},
            "partition_key": "user_id",
            "ordering_key": "tenant",
            "sort_key": "created_at",
            "idempotency_key": "request_id"
        })
    );
    assert_eq!(hidden.masked, ["configuration.routing_key", "configuration.options.routingKey"], "{hidden:?}");
}

#[test]
fn a_secret_reference_shaped_like_a_credential_is_masked_and_a_secret_id_is_kept() {
    let (configuration, hidden) = hide_configuration(json!({
        "db_secret_id": "postgres://u:hunter2@h/db",
        "smtp_password_secret_id": "smtp-secret",
        "headers_secret_id": {"X-Auth-Token": "token-key", "X-Api-Key": "Bearer abc"},
        "auth": {"db_secret_id": "postgres://u:hunter2@h/db", "token_secret_id": "token-ref"},
        "options": {"db_secret_id": "postgres://u:hunter2@h/db"}
    }));

    assert_eq!(
        configuration,
        json!({
            "db_secret_id": PUT_BACK,
            "smtp_password_secret_id": "smtp-secret",
            "headers_secret_id": {"X-Auth-Token": "token-key", "X-Api-Key": PUT_BACK},
            "auth": {"db_secret_id": PUT_BACK, "token_secret_id": "token-ref"},
            "options": {"db_secret_id": PUT_BACK}
        })
    );
    assert_eq!(
        hidden.masked,
        [
            "configuration.db_secret_id",
            "configuration.headers_secret_id.X-Api-Key",
            "configuration.auth.db_secret_id",
            "configuration.options.db_secret_id",
        ],
        "{hidden:?}"
    );
    assert!(hidden.removed.is_empty(), "{hidden:?}");
}

#[test]
fn descriptive_fields_under_a_credential_are_kept_unless_shaped_like_one_and_a_username_is_masked() {
    let (configuration, hidden) = hide_configuration(json!({
        "x": {
            "client_credentials": {
                "kid": "k-1",
                "key_id": "k-2",
                "clientId": "c-1",
                "CLIENT_ID": "c-2",
                "region": "eu",
                "port": 443,
                "audience": "https://api.example.com",
                "scope": "read write",
                "scopes": ["read", "write"],
                "token_url": "https://idp.example.com/token",
                "username": "svc",
                "client_secret": "s-1"
            },
            "auth": {"token_url": "https://u:p@idp.example.com/token", "client_id": "Bearer abc"}
        }
    }));

    assert_eq!(
        configuration,
        json!({
            "x": {
                "client_credentials": {
                    "kid": "k-1",
                    "key_id": "k-2",
                    "clientId": "c-1",
                    "CLIENT_ID": "c-2",
                    "region": "eu",
                    "port": 443,
                    "audience": "https://api.example.com",
                    "scope": "read write",
                    "scopes": ["read", "write"],
                    "token_url": "https://idp.example.com/token",
                    "username": PUT_BACK,
                    "client_secret": PUT_BACK
                },
                "auth": {"token_url": PUT_BACK, "client_id": PUT_BACK}
            }
        })
    );
    assert_eq!(
        hidden.masked,
        [
            "configuration.x.auth.client_id",
            "configuration.x.auth.token_url",
            "configuration.x.client_credentials.client_secret",
            "configuration.x.client_credentials.username",
        ],
        "{hidden:?}"
    );
}

#[test]
fn a_bare_id_under_a_credential_is_masked_while_kid_key_id_and_client_id_are_kept() {
    let (configuration, hidden) = hide_configuration(json!({
        "a": {"token": {"id": "t-1"}},
        "x": {
            "token": {"id": "gAAAAABkKeystoneToken"},
            "auth": {"id": "ghp_abc"},
            "api_key": {"id": "sk_live_abc", "kid": "k-1", "key_id": "k-2", "client_id": "c-1"}
        }
    }));

    assert_eq!(
        configuration,
        json!({
            "a": {"token": {"id": PUT_BACK}},
            "x": {
                "token": {"id": PUT_BACK},
                "auth": {"id": PUT_BACK},
                "api_key": {"id": PUT_BACK, "kid": "k-1", "key_id": "k-2", "client_id": "c-1"}
            }
        })
    );
    assert_eq!(
        hidden.masked,
        [
            "configuration.a.token.id",
            "configuration.x.api_key.id",
            "configuration.x.auth.id",
            "configuration.x.token.id",
        ],
        "{hidden:?}"
    );
}

#[test]
fn a_credential_object_at_the_top_level_is_still_removed_whole() {
    let (configuration, hidden) = hide_configuration(json!({
        "client_secret": {"type": "basic", "value": "s-1"},
        "auth_token": [{"value": "t-1"}],
        "headers": {"Authorization": {"type": "bearer", "value": "t-2"}}
    }));

    assert_eq!(configuration, json!({"headers": {}}));
    assert_eq!(
        hidden.removed,
        ["configuration.auth_token", "configuration.client_secret", "configuration.headers.Authorization"],
        "{hidden:?}"
    );
    assert!(hidden.masked.is_empty(), "{hidden:?}");
}

#[test]
fn a_value_agent_stream_does_not_return_gets_its_own_hint_instead_of_api_get() {
    let (_, enter_again) = hide_configuration(json!({"headers": "Authorization: Bearer abc"}));
    let (_, in_secrets) = hide_configuration(json!({"Headers": {"Authorization": "Bearer abc", "Accept": "*/*"}}));
    let (_, mixed) = hide_configuration(json!({
        "HEADERS": {"X-Api-Key": "k-1", "Accept": "*/*"},
        "auth": {"api_key": "k-2"},
        "headers": ["Authorization: Bearer abc"]
    }));

    assert_eq!(
        enter_again
            .put_back_note()
            .as_deref(),
        Some(
            "note: put the real value back in 'configuration.headers' before sending this to create or update, \
             which refuse the placeholder; removing such a field deletes it from the integration. Agent Stream \
             does not return the stored value there, so enter it again."
        )
    );
    assert_eq!(
        in_secrets
            .put_back_note()
            .as_deref(),
        Some(
            "note: put the real value back in 'configuration.Headers.Authorization' before sending this to \
             create or update, which refuse the placeholder; removing such a field deletes it from the \
             integration. Agent Stream does not return a credential header there and will not take one inline, \
             so store the value in Secrets and reference it in `headers_secret_id`, as {\"<header>\": \
             \"<secret ID>\"}, instead; the webhook sends only a lowercase `headers`."
        )
    );
    assert_eq!(
        mixed
            .put_back_note()
            .as_deref(),
        Some(
            "note: put the real value back in 'configuration.HEADERS.X-Api-Key', 'configuration.headers', \
             'configuration.auth.api_key' before sending this to create or update, which refuse the placeholder; \
             removing such a field deletes it from the integration. For 'configuration.auth.api_key': `fabric \
             agent-stream api get /v1/integrations/<ID>` prints the stored configuration as Agent Stream \
             returns it. For 'configuration.headers': Agent Stream does not return the stored value there, so \
             enter it again. For 'configuration.HEADERS.X-Api-Key': Agent Stream does not return a credential \
             header there and will not take one inline, so store the value in Secrets and reference it in \
             `headers_secret_id`, as {\"<header>\": \"<secret ID>\"}, instead; the webhook sends only a \
             lowercase `headers`."
        )
    );
    assert_eq!(agent_stream_read_back(&["configuration", "Headers"]), ReadBack::EnterAgain);
    assert_eq!(agent_stream_read_back(&["configuration", "Headers", "Authorization"]), ReadBack::InSecrets);
    assert_eq!(agent_stream_read_back(&["configuration", "headers", "Authorization"]), ReadBack::InSecrets);
    assert_eq!(agent_stream_read_back(&["configuration", "headers", "Accept"]), ReadBack::Returned);
    assert_eq!(agent_stream_read_back(&["configuration", "headers", "X-Custom", "token"]), ReadBack::Returned);
    assert_eq!(agent_stream_read_back(&["configuration", "options", "headers"]), ReadBack::Returned);
}

#[test]
fn the_notes_name_every_hidden_value_and_ask_for_each_nested_one_back() {
    let (_, hidden) = hide_configuration(json!({
        "smtp_password": "hunter2",
        "auth": {"API_KEY": "k-1"},
        "brokers": [{"sasl_password": "p-1"}]
    }));

    assert_eq!(
        hidden_fields_note(&hidden.names()).as_deref(),
        Some(
            "note: hid 'configuration.smtp_password', 'configuration.auth.API_KEY', \
             'configuration.brokers.sasl_password'."
        )
    );
    assert_eq!(
        hidden
            .put_back_note()
            .as_deref(),
        Some(
            "note: put the real value back in 'configuration.auth.API_KEY', 'configuration.brokers.sasl_password' \
             before sending this to create or update, which refuse the placeholder; removing such a field \
             deletes it from the integration. `fabric agent-stream api get /v1/integrations/<ID>` prints the \
             stored configuration as Agent Stream returns it."
        )
    );
    let mut top_level_only = HiddenIntegrationCredentials::default();
    top_level_only.absorb(
        HiddenIntegrationCredentials {
            removed: vec!["configuration.smtp_password".to_owned()],
            ..HiddenIntegrationCredentials::default()
        },
        None,
    );
    assert_eq!(top_level_only.put_back_note(), None);
}

#[test]
fn a_listed_integration_names_each_masked_value_with_its_id() {
    let mut value = json!([
        {"id": "in-1", "configuration": {"auth": {"API_KEY": "k-1"}}},
        {"id": "in-2", "configuration": {"auth": {"API_KEY": "k-2"}}}
    ]);

    let hidden = hide_integration_credentials(&mut value);

    assert_eq!(hidden.names(), ["configuration.auth.API_KEY"]);
    assert!(
        hidden
            .put_back_note()
            .is_some_and(|note| note.starts_with(
                "note: put the real value back in 'configuration.auth.API_KEY' of in-1, \
                 'configuration.auth.API_KEY' of in-2 before sending"
            )),
        "{hidden:?}"
    );
}

#[test]
fn integration_references_pins_placeholders_and_empty_values_are_kept() {
    let configuration = json!({
        "smtp_password_secret_id": "smtp-key",
        "headers_secret_id": {"X-Auth-Token": "token-key"},
        "pinned_destination": {"url": "hooks.example.com:443"},
        "webhook_url": "${WEBHOOK_URL}",
        "auth_token": " ${_TOKEN} ${REGION} ",
        "smtp_username": "mailer",
        "api_key": "",
        "secret_key": null,
        "headers": {"X-Session": ""},
        "auth": {"api_key_secret_id": "nested-key", "token": "${TOKEN}"}
    });
    let mut value = json!({"id": "in-1", "content": {"api_key": "in content"}, "configuration": configuration});

    let hidden = hide_integration_credentials(&mut value);

    assert_eq!(hidden, HiddenIntegrationCredentials::default());
    assert_eq!(value["configuration"], configuration);
    assert_eq!(value["content"], json!({"api_key": "in content"}));
}

#[test]
fn a_placeholder_with_a_default_or_beside_text_is_treated_as_a_secret() {
    let mut value = json!({"configuration": {
        "password": "${SMTP_PASSWORD:hunter2}",
        "token": "Bearer ${TOKEN}",
        "secret": "${}",
        "redis_url": 6379
    }});

    let hidden = hide_integration_credentials(&mut value);

    assert_eq!(value, json!({"configuration": {}}));
    assert_eq!(hidden.removed.len(), 4, "{hidden:?}");
}

#[test]
fn an_integration_without_an_object_configuration_is_left_alone() {
    for mut value in [json!({"id": "in-1", "configuration": "smtp_password"}), json!({"id": "in-1"}), json!([])] {
        let before = value.clone();

        assert_eq!(hide_integration_credentials(&mut value), HiddenIntegrationCredentials::default());
        assert_eq!(value, before);
    }
}

#[test]
fn a_hidden_header_name_is_cleaned_for_the_terminal() {
    let mut value = json!({"configuration": {
        "headers": {"X-Token\u{1b}[31m": "abc"},
        "proxy": {"headers": {"X-Token\u{1b}[32m": "def"}}
    }});

    let hidden = hide_integration_credentials(&mut value);

    assert_eq!(hidden.names().len(), 2, "{hidden:?}");
    for name in hidden.names() {
        assert!(!name.contains('\u{1b}'), "{name:?}");
    }
}
