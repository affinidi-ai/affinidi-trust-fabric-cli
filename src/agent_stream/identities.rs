//! `fabric agent-stream identities`: the did:webvh identities of an Agent
//! Stream, run through the identity commands Agent Gateway uses.

use std::path::PathBuf;

use clap::Subcommand;

use crate::commands::{self};

#[derive(Debug, Subcommand)]
pub enum IdentityCommand {
    /// List the did:webvh identities you may manage.
    ///
    /// Agent Stream lists the identities you own and those with no owner.
    List,
    /// Get an identity by ID.
    ///
    /// Agent Stream answers with the public key only, never the private one.
    /// `integrations` is a reserved sibling route and returns the identity
    /// integrations configuration rather than an identity.
    Get {
        /// Identity's UUID, as `list` prints it, not its DID.
        id: String,
    },
    /// Create an identity, optionally from a JSON document.
    ///
    /// Without --file Agent Stream generates an Ed25519 key pair and uses a
    /// DID path of `agents/<uuid>`. To bring your own keys, put them under
    /// `key_pair` as JWKs, not PEM.
    #[command(after_long_help = CREATE_EXAMPLES)]
    Create {
        /// JSON document `{did_path?, metadata?, key_pair?}`. Every field is
        /// optional; Agent Stream fills in whatever the document omits. A key
        /// pair belongs under `key_pair`: an unwrapped one is rejected,
        /// because Agent Stream would ignore it and install one of its own.
        #[arg(short, long)]
        file: Option<PathBuf>,
    },
    /// Update an identity's DID document from a JSON document.
    ///
    /// A deactivated identity, or a connection point's identity, cannot be
    /// updated.
    #[command(after_long_help = UPDATE_EXAMPLES)]
    Update {
        id: String,
        /// JSON document `{did_document, update_keys?, ttl?}`. A bare DID
        /// document is rejected: it belongs under `did_document`.
        #[arg(short, long)]
        file: PathBuf,
    },
    /// Rotate an identity's signing keys.
    ///
    /// The command asks for confirmation first unless you pass --yes, because
    /// the new key takes over at once, the old key stops working, and the
    /// rotation cannot be undone. Without a terminal it refuses before
    /// sending anything unless --yes is given. With `--file -` the document
    /// comes from standard input, which then cannot answer the prompt, so
    /// pass --yes. The answer carries the new public key as
    /// `new_public_key`. Without --file Agent Stream generates the new key
    /// pair. A deactivated identity, or a connection point's identity, cannot
    /// be rotated.
    #[command(name = "rotate-keys", after_long_help = ROTATE_KEYS_EXAMPLES)]
    RotateKeys {
        id: String,
        /// JSON document `{"new_key_pair": {public_key, private_key,
        /// key_type?}}`, both keys JWKs, not PEM. A document without
        /// `new_key_pair` is rejected, because Agent Stream would ignore it
        /// and install a key pair of its own.
        #[arg(short, long)]
        file: Option<PathBuf>,
        /// Skip the confirmation prompt. Required when running
        /// non-interactively or reading the document from standard input.
        #[arg(short, long)]
        yes: bool,
    },
    /// Transfer an identity to a new controller.
    ///
    /// The command asks for confirmation first unless you pass --yes, and the
    /// transfer cannot be undone. The question names the document's
    /// `new_controller`, so the document is read first: a missing file, or a
    /// document without `new_controller`, is refused before the question, and
    /// the document the question named is the one sent. With `--file -` the
    /// document comes from standard input, which then cannot answer the
    /// prompt, so pass --yes.
    /// `new_controller` must be a DID. `current_owner_authorization` proves
    /// control of the identity's current signing key: a compact JWS (alg
    /// EdDSA, with a `kid` naming a verification method of this DID) whose
    /// payload carries an `iat` at most 5 minutes old and the challenge
    /// `transfer-ownership:<did>:<version-id>:<new-controller>`, where
    /// <version-id> is the identity's latest `version_id` (see `history`). A
    /// deactivated identity, or a connection point's identity, cannot be
    /// transferred.
    #[command(after_long_help = TRANSFER_EXAMPLES)]
    Transfer {
        id: String,
        /// JSON document `{new_controller, current_owner_authorization,
        /// new_owner_authorization?, new_ownership_proof?, transfer_reason?}`.
        #[arg(short, long)]
        file: PathBuf,
        /// Skip the confirmation prompt. Required when running
        /// non-interactively or reading the document from standard input.
        #[arg(short, long)]
        yes: bool,
    },
    /// Show an identity's version history.
    History { id: String },
    /// Read or write an identity's trust-score policy.
    ///
    /// Agent Stream stores this policy and returns it, but does not enforce
    /// it on requests. Unrelated to `fabric agent-stream policies`, which
    /// manages the Rego policy definitions Agent Stream does enforce.
    #[command(name = "trust-policy")]
    TrustPolicy {
        #[command(subcommand)]
        command: TrustPolicyCommand,
    },
    /// Deactivate an identity.
    ///
    /// This is the identity's delete route. The command asks for
    /// confirmation first unless you pass --yes, and the deactivation cannot
    /// be undone. Agent Stream appends a deactivation entry to the DID log
    /// and clears the identity's active flag. The record is kept and stays
    /// readable, but a deactivated identity cannot be updated, rotated,
    /// transferred or deactivated again. A connection point's identity cannot
    /// be deactivated.
    #[command(after_long_help = DEACTIVATE_EXAMPLES)]
    Deactivate {
        id: String,
        /// Skip the confirmation prompt. Required when running non-interactively.
        #[arg(short, long)]
        yes: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum TrustPolicyCommand {
    /// Get an identity's trust-score policy.
    ///
    /// Agent Stream returns its built-in defaults for an identity that has
    /// never had a policy set, so a result does not prove one was configured.
    Get { id: String },
    /// Set an identity's trust-score policy from a JSON document.
    ///
    /// Send the document `trust-policy get <id> --output json` returns, edited:
    /// the policy under `config`, holding `minTrustScore` (0.0 to 1.0) and,
    /// for each of five components, a threshold, a weight and whether it is
    /// required. The stored policy is replaced as a whole. A connection
    /// point's identity cannot have its policy set.
    #[command(after_long_help = TRUST_POLICY_SET_EXAMPLES)]
    Set {
        id: String,
        /// JSON document `{"config": {...}}`. A bare policy, without the
        /// `config` wrapper, is refused and never sent.
        #[arg(short, long)]
        file: PathBuf,
    },
}

/// Examples shown at the bottom of `identities create --help`.
const CREATE_EXAMPLES: &str = r#"Examples:
  Let Agent Stream generate the keys:
    fabric agent-stream identities create

  Choose the DID path and bring your own Ed25519 key pair:
    fabric agent-stream identities create --file identity.json
  where identity.json is:
    {
      "did_path": "agents/billing",
      "key_pair": {
        "public_key":  {"kty": "OKP", "crv": "Ed25519", "x": "<base64url>"},
        "private_key": {"kty": "OKP", "crv": "Ed25519",
                        "x": "<base64url>", "d": "<base64url>"},
        "key_type": "Ed25519"
      }
    }"#;

/// Examples shown at the bottom of `identities update --help`.
const UPDATE_EXAMPLES: &str = r#"Examples:
  Replace the DID document:
    fabric agent-stream identities update <id> --file identity-update.json
  where identity-update.json wraps the complete new DID document:
    {"did_document": {"id": "did:webvh:...", "verificationMethod": [...]}}"#;

/// Examples shown at the bottom of `identities rotate-keys --help`.
const ROTATE_KEYS_EXAMPLES: &str = r#"Examples:
  Let Agent Stream generate the new key pair, after the prompt:
    fabric agent-stream identities rotate-keys <id>

  Rotate from a script, with no prompt:
    fabric agent-stream identities rotate-keys <id> --yes

  Supply your own Ed25519 key pair:
    fabric agent-stream identities rotate-keys <id> --file rotate-keys.json
  where rotate-keys.json is:
    {
      "new_key_pair": {
        "public_key":  {"kty": "OKP", "crv": "Ed25519", "x": "<base64url>"},
        "private_key": {"kty": "OKP", "crv": "Ed25519",
                        "x": "<base64url>", "d": "<base64url>"}
      }
    }"#;

/// Examples shown at the bottom of `identities transfer --help`.
const TRANSFER_EXAMPLES: &str = r#"Examples:
  Find the latest version_id to sign into the challenge:
    fabric agent-stream identities history <id> --output json

  Transfer the identity after the prompt:
    fabric agent-stream identities transfer <id> --file transfer.json
  where transfer.json is:
    {
      "new_controller": "did:web:partner.example.com",
      "current_owner_authorization": "<compact JWS>",
      "transfer_reason": "Handed over to partner"
    }

  Transfer it from a script, with no prompt:
    fabric agent-stream identities transfer <id> --file transfer.json --yes"#;

/// Examples shown at the bottom of `identities deactivate --help`.
const DEACTIVATE_EXAMPLES: &str = r#"Examples:
  Deactivate an identity after the prompt:
    fabric agent-stream identities deactivate <id>

  Deactivate it from a script, with no prompt:
    fabric agent-stream identities deactivate <id> --yes"#;

/// Examples shown at the bottom of `identities trust-policy set --help`.
const TRUST_POLICY_SET_EXAMPLES: &str = r#"Examples:
  Save the current policy, edit it, and send it back:
    fabric agent-stream identities trust-policy get <id> --output json > \
      trust-policy.json
    fabric agent-stream identities trust-policy set <id> \
      --file trust-policy.json"#;

impl IdentityCommand {
    /// Whether this is a deactivate, a transfer, or a key rotation that asks
    /// for confirmation first, because --yes was not given.
    fn asks_first(&self) -> bool {
        matches!(
            self,
            Self::Deactivate { yes: false, .. }
                | Self::Transfer { yes: false, .. }
                | Self::RotateKeys { yes: false, .. }
        )
    }
}

impl commands::SharedCommand {
    /// The shared form of an Agent Stream identity command, which remembers
    /// whether a deactivate, a transfer, or a key rotation asks for
    /// confirmation first.
    pub(crate) fn identities(command: IdentityCommand) -> Self {
        Self::Identities {
            ask_first: command.asks_first(),
            command: command.into(),
        }
    }
}

impl From<IdentityCommand> for commands::IdentityCommand {
    fn from(command: IdentityCommand) -> Self {
        match command {
            IdentityCommand::List => Self::List,
            // Agent Stream never sends the private key, so there is nothing
            // for --reveal to show.
            IdentityCommand::Get { id } => Self::Get { id, reveal: false },
            IdentityCommand::Create { file } => Self::Create { file },
            IdentityCommand::Update { id, file } => Self::Update { id, file },
            IdentityCommand::RotateKeys { id, file, .. } => Self::RotateKeys { id, file },
            IdentityCommand::Transfer { id, file, .. } => Self::Transfer { id, file },
            IdentityCommand::History { id } => Self::History { id },
            IdentityCommand::TrustPolicy { command } => Self::TrustPolicy {
                command: match command {
                    TrustPolicyCommand::Get { id } => commands::TrustPolicyCommand::Get { id },
                    TrustPolicyCommand::Set { id, file } => commands::TrustPolicyCommand::Set { id, file },
                },
            },
            IdentityCommand::Deactivate { id, .. } => Self::Deactivate { id },
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;
    use crate::{
        agent_stream::test_support::{ScriptedPrompter, request_body, scripted_agent_stream, start_lines},
        client::GatewayClient,
        commands::{Cli, Output, SharedCommand, run_shared, run_shared_with},
    };

    const TOKEN: &str = "aspat_test";

    fn client(host: String) -> GatewayClient {
        GatewayClient::for_agent_stream(host, TOKEN).expect("client")
    }

    fn json_file(contents: &str) -> tempfile::NamedTempFile {
        let file = tempfile::NamedTempFile::new().expect("temp file");
        std::fs::write(file.path(), contents).expect("write the document");
        file
    }

    #[tokio::test]
    async fn each_command_reaches_its_identity_route() {
        let (host, requests) = scripted_agent_stream(vec![
            ("GET /api/v1/identities/i-1/history", "HTTP/1.1 200 OK", "[]"),
            ("GET /api/v1/identities/i-1/policy", "HTTP/1.1 200 OK", "{}"),
            ("PUT /api/v1/identities/i-1/policy", "HTTP/1.1 200 OK", "{}"),
            ("POST /api/v1/identities/i-1/update", "HTTP/1.1 200 OK", "{}"),
            ("POST /api/v1/identities/i-1/rotate-keys", "HTTP/1.1 200 OK", "{}"),
            ("POST /api/v1/identities/i-1/transfer", "HTTP/1.1 200 OK", "{}"),
            ("GET /api/v1/identities/i-1", "HTTP/1.1 200 OK", r#"{"id":"i-1"}"#),
            ("DELETE /api/v1/identities/i-1", "HTTP/1.1 200 OK", "{}"),
            ("POST /api/v1/identities", "HTTP/1.1 201 Created", r#"{"id":"i-1"}"#),
            ("GET /api/v1/identities", "HTTP/1.1 200 OK", r#"{"identities":[],"count":0}"#),
        ])
        .await;
        let client = client(host);
        let document = json_file(r#"{"did_document":{}}"#);
        let policy = json_file(r#"{"config":{"minTrustScore":0.9}}"#);
        let id = || "i-1".to_owned();
        let path = |file: &tempfile::NamedTempFile| file.path().to_path_buf();

        for command in [
            IdentityCommand::List,
            IdentityCommand::Get { id: id() },
            IdentityCommand::Create { file: None },
            IdentityCommand::Update {
                id: id(),
                file: path(&document),
            },
            IdentityCommand::RotateKeys {
                id: id(),
                file: None,
                yes: true,
            },
            IdentityCommand::Transfer {
                id: id(),
                file: path(&document),
                yes: true,
            },
            IdentityCommand::History { id: id() },
            IdentityCommand::TrustPolicy {
                command: TrustPolicyCommand::Get { id: id() },
            },
            IdentityCommand::TrustPolicy {
                command: TrustPolicyCommand::Set { id: id(), file: path(&policy) },
            },
            IdentityCommand::Deactivate { id: id(), yes: true },
        ] {
            run_shared(&client, SharedCommand::identities(command), Output::Json)
                .await
                .expect("the command succeeds");
        }

        assert_eq!(
            start_lines(&requests),
            [
                "GET /api/v1/identities HTTP/1.1",
                "GET /api/v1/identities/i-1 HTTP/1.1",
                "POST /api/v1/identities HTTP/1.1",
                "POST /api/v1/identities/i-1/update HTTP/1.1",
                "POST /api/v1/identities/i-1/rotate-keys HTTP/1.1",
                "POST /api/v1/identities/i-1/transfer HTTP/1.1",
                "GET /api/v1/identities/i-1/history HTTP/1.1",
                "GET /api/v1/identities/i-1/policy HTTP/1.1",
                "PUT /api/v1/identities/i-1/policy HTTP/1.1",
                "DELETE /api/v1/identities/i-1 HTTP/1.1",
            ]
        );
    }

    #[tokio::test]
    async fn the_refusals_of_a_document_agent_stream_would_misread_name_agent_stream_and_send_nothing() {
        let (host, requests) = scripted_agent_stream(vec![]).await;
        let client = client(host);
        let bare_key_pair = json_file(r#"{"public_key":{"x":"p"}}"#);
        let bare_policy = json_file(r#"{"minTrustScore":0.9}"#);

        let create = run_shared(
            &client,
            SharedCommand::identities(IdentityCommand::Create {
                file: Some(
                    bare_key_pair
                        .path()
                        .to_path_buf(),
                ),
            }),
            Output::Table,
        )
        .await
        .expect_err("an unwrapped key pair");
        let rotate = run_shared(
            &client,
            SharedCommand::identities(IdentityCommand::RotateKeys {
                id: "i-1".to_owned(),
                file: Some(
                    bare_key_pair
                        .path()
                        .to_path_buf(),
                ),
                yes: true,
            }),
            Output::Table,
        )
        .await
        .expect_err("an unwrapped key pair");
        let trust_policy = run_shared(
            &client,
            SharedCommand::identities(IdentityCommand::TrustPolicy {
                command: TrustPolicyCommand::Set {
                    id: "i-1".to_owned(),
                    file: bare_policy
                        .path()
                        .to_path_buf(),
                },
            }),
            Output::Table,
        )
        .await
        .expect_err("a bare policy");

        assert!(
            create.to_string().ends_with(
                "x and d. Agent Stream ignores an unwrapped document and installs a key pair of its own instead."
            ),
            "{create}"
        );
        assert!(
            rotate.to_string().ends_with(
                "x and d. Agent Stream ignores an unwrapped document and installs a key pair of its own instead."
            ),
            "{rotate}"
        );
        assert_eq!(
            trust_policy.to_string(),
            r#"--file document must wrap the policy: {"config": {...}}. Take the document to edit from `fabric agent-stream identities trust-policy get <id> --output json`, which carries the policy under the same key."#
        );
        assert!(start_lines(&requests).is_empty());
    }

    #[tokio::test]
    async fn a_transfer_whose_proof_agent_stream_rejects_blames_the_proof_and_not_the_access_token() {
        let (host, requests) = scripted_agent_stream(vec![(
            "POST /api/v1/identities/i-1/transfer",
            "HTTP/1.1 401 Unauthorized",
            r#"{"error":"Current owner authorization rejected"}"#,
        )])
        .await;
        let document =
            json_file(r#"{"new_controller":"did:web:partner.example.com","current_owner_authorization":"x"}"#);

        let error = run_shared(
            &client(host),
            SharedCommand::identities(IdentityCommand::Transfer {
                id: "i-1".to_owned(),
                file: document.path().to_path_buf(),
                yes: true,
            }),
            Output::Table,
        )
        .await
        .expect_err("Agent Stream rejects the proof");

        let text = error.to_string();
        assert!(text.starts_with("Agent Stream rejected the transfer's `current_owner_authorization`"), "{text}");
        assert!(text.contains("`fabric agent-stream identities transfer --help`"), "{text}");
        assert!(!text.contains("log in"), "{text}");
        assert_eq!(start_lines(&requests), ["POST /api/v1/identities/i-1/transfer HTTP/1.1"]);
    }

    #[test]
    fn get_has_no_reveal_flag_since_agent_stream_never_sends_the_private_key() {
        Cli::try_parse_from(["fabric", "agent-stream", "identities", "get", "i-1"]).expect("get parses");
        let error = Cli::try_parse_from(["fabric", "agent-stream", "identities", "get", "i-1", "--reveal"])
            .expect_err("--reveal would show nothing more");

        assert_eq!(error.kind(), clap::error::ErrorKind::UnknownArgument, "{error}");
    }

    /// The identity list, which the questions read the DID from: it carries no
    /// key pair, while the identity's own route can.
    const IDENTITY_LIST: &str = r#"{"identities":[{"id":"i-0","did":"did:webvh:abc:example.com:agents:other"},{"id":"i-1","did":"did:webvh:abc:example.com:agents:billing"}],"count":2}"#;

    fn deactivate(yes: bool) -> SharedCommand {
        SharedCommand::identities(IdentityCommand::Deactivate { id: "i-1".to_owned(), yes })
    }

    #[tokio::test]
    async fn a_declined_deactivate_names_the_identity_warns_and_sends_nothing_else() {
        let (host, requests) =
            scripted_agent_stream(vec![("GET /api/v1/identities", "HTTP/1.1 200 OK", IDENTITY_LIST)]).await;
        let mut prompter = ScriptedPrompter::answering(false);

        run_shared_with(&client(host.clone()), deactivate(false), Output::Table, &mut prompter)
            .await
            .expect("a declined deactivate is not an error");

        assert_eq!(
            prompter.questions,
            [format!(
                "Deactivate identity 'did:webvh:abc:example.com:agents:billing' (i-1) on {host}? This cannot be \
                 undone."
            )]
        );
        assert_eq!(prompter.aborted, ["Aborted. Identity 'i-1' was not deactivated."]);
        assert_eq!(start_lines(&requests), ["GET /api/v1/identities HTTP/1.1"]);
    }

    #[tokio::test]
    async fn a_deactivate_answered_yes_sends_the_delete_after_the_question() {
        let (host, requests) = scripted_agent_stream(vec![
            ("GET /api/v1/identities", "HTTP/1.1 200 OK", IDENTITY_LIST),
            ("DELETE /api/v1/identities/i-1", "HTTP/1.1 200 OK", "{}"),
        ])
        .await;
        let mut prompter = ScriptedPrompter::answering(true);

        run_shared_with(&client(host), deactivate(false), Output::Table, &mut prompter)
            .await
            .expect("deactivate");

        assert_eq!(
            start_lines(&requests),
            ["GET /api/v1/identities HTTP/1.1", "DELETE /api/v1/identities/i-1 HTTP/1.1"]
        );
    }

    #[tokio::test]
    async fn a_deactivate_with_yes_sends_the_delete_without_asking() {
        let (host, requests) =
            scripted_agent_stream(vec![("DELETE /api/v1/identities/i-1", "HTTP/1.1 200 OK", "{}")]).await;
        let mut prompter = ScriptedPrompter::answering(false);

        run_shared_with(&client(host), deactivate(true), Output::Table, &mut prompter)
            .await
            .expect("deactivate");

        assert!(prompter.questions.is_empty(), "{:?}", prompter.questions);
        assert_eq!(start_lines(&requests), ["DELETE /api/v1/identities/i-1 HTTP/1.1"]);
    }

    fn rotate_keys(yes: bool) -> SharedCommand {
        SharedCommand::identities(IdentityCommand::RotateKeys {
            id: "i-1".to_owned(),
            file: None,
            yes,
        })
    }

    #[tokio::test]
    async fn a_declined_key_rotation_names_the_identity_warns_and_sends_no_rotation() {
        let (host, requests) =
            scripted_agent_stream(vec![("GET /api/v1/identities", "HTTP/1.1 200 OK", IDENTITY_LIST)]).await;
        let mut prompter = ScriptedPrompter::answering(false);

        run_shared_with(&client(host.clone()), rotate_keys(false), Output::Table, &mut prompter)
            .await
            .expect("a declined rotation is not an error");

        assert_eq!(
            prompter.questions,
            [format!(
                "Rotate the signing keys of identity 'did:webvh:abc:example.com:agents:billing' (i-1) on {host}? The \
                 old key stops working at once, and this cannot be undone."
            )]
        );
        assert_eq!(prompter.aborted, ["Aborted. The keys of identity 'i-1' were not rotated."]);
        assert_eq!(start_lines(&requests), ["GET /api/v1/identities HTTP/1.1"]);
    }

    #[tokio::test]
    async fn a_key_rotation_answered_yes_sends_the_rotation_after_the_question() {
        let (host, requests) = scripted_agent_stream(vec![
            ("GET /api/v1/identities", "HTTP/1.1 200 OK", IDENTITY_LIST),
            ("POST /api/v1/identities/i-1/rotate-keys", "HTTP/1.1 200 OK", "{}"),
        ])
        .await;
        let mut prompter = ScriptedPrompter::answering(true);

        run_shared_with(&client(host), rotate_keys(false), Output::Table, &mut prompter)
            .await
            .expect("rotate-keys");

        assert_eq!(prompter.questions.len(), 1);
        assert_eq!(
            start_lines(&requests),
            ["GET /api/v1/identities HTTP/1.1", "POST /api/v1/identities/i-1/rotate-keys HTTP/1.1"]
        );
    }

    #[tokio::test]
    async fn a_key_rotation_with_yes_sends_the_rotation_without_asking() {
        let (host, requests) =
            scripted_agent_stream(vec![("POST /api/v1/identities/i-1/rotate-keys", "HTTP/1.1 200 OK", "{}")]).await;
        let mut prompter = ScriptedPrompter::answering(false);

        run_shared_with(&client(host), rotate_keys(true), Output::Table, &mut prompter)
            .await
            .expect("rotate-keys");

        assert!(prompter.questions.is_empty(), "{:?}", prompter.questions);
        assert_eq!(start_lines(&requests), ["POST /api/v1/identities/i-1/rotate-keys HTTP/1.1"]);
    }

    const TRANSFER: &str = r#"{"new_controller":"did:web:partner.example.com","current_owner_authorization":"jws"}"#;

    fn transfer(
        file: &std::path::Path,
        yes: bool,
    ) -> SharedCommand {
        SharedCommand::identities(IdentityCommand::Transfer {
            id: "i-1".to_owned(),
            file: file.to_path_buf(),
            yes,
        })
    }

    #[tokio::test]
    async fn a_declined_transfer_names_where_the_identity_goes_warns_and_sends_no_transfer() {
        let (host, requests) =
            scripted_agent_stream(vec![("GET /api/v1/identities", "HTTP/1.1 200 OK", IDENTITY_LIST)]).await;
        let document = json_file(TRANSFER);
        let mut prompter = ScriptedPrompter::answering(false);

        run_shared_with(&client(host.clone()), transfer(document.path(), false), Output::Table, &mut prompter)
            .await
            .expect("a declined transfer is not an error");

        assert_eq!(
            prompter.questions,
            [format!(
                "Transfer identity 'did:webvh:abc:example.com:agents:billing' (i-1) on {host} to \
                 did:web:partner.example.com? This cannot be undone."
            )]
        );
        assert_eq!(prompter.aborted, ["Aborted. Identity 'i-1' was not transferred."]);
        assert_eq!(start_lines(&requests), ["GET /api/v1/identities HTTP/1.1"]);
    }

    #[tokio::test]
    async fn a_transfer_answered_yes_sends_the_document_the_question_named() {
        let (host, requests) = scripted_agent_stream(vec![
            ("POST /api/v1/identities/i-1/transfer", "HTTP/1.1 200 OK", r#"{"id":"i-1"}"#),
            ("GET /api/v1/identities", "HTTP/1.1 200 OK", IDENTITY_LIST),
        ])
        .await;
        let document = json_file(TRANSFER);
        let mut prompter = ScriptedPrompter::answering(true);

        run_shared_with(&client(host), transfer(document.path(), false), Output::Json, &mut prompter)
            .await
            .expect("transfer");

        assert_eq!(prompter.questions.len(), 1);
        assert!(prompter.aborted.is_empty(), "{:?}", prompter.aborted);
        assert_eq!(
            start_lines(&requests),
            ["GET /api/v1/identities HTTP/1.1", "POST /api/v1/identities/i-1/transfer HTTP/1.1"]
        );
        let sent: serde_json::Value =
            serde_json::from_str(request_body(&requests.lock().unwrap()[1])).expect("JSON body");
        assert_eq!(sent, serde_json::from_str::<serde_json::Value>(TRANSFER).expect("JSON"));
    }

    #[tokio::test]
    async fn a_transfer_with_no_document_or_no_new_controller_is_refused_before_the_question() {
        let (host, requests) = scripted_agent_stream(vec![]).await;
        let no_controller = json_file(r#"{"current_owner_authorization":"jws"}"#);
        let not_json = json_file("not json");
        let missing = no_controller
            .path()
            .with_extension("missing");

        for (file, refusal) in [
            (no_controller.path(), "the --file document has no `new_controller`".to_owned()),
            (not_json.path(), format!("parse {} as JSON", not_json.path().display())),
            (missing.as_path(), format!("read {}", missing.display())),
        ] {
            let mut prompter = ScriptedPrompter::answering(true);

            let error = run_shared_with(&client(host.clone()), transfer(file, false), Output::Table, &mut prompter)
                .await
                .expect_err("refused before the question");

            assert!(
                error
                    .to_string()
                    .starts_with(&refusal),
                "{error:#}"
            );
            assert!(prompter.questions.is_empty(), "{:?}", prompter.questions);
        }
        assert!(start_lines(&requests).is_empty(), "{:?}", start_lines(&requests));
    }

    #[test]
    fn only_a_deactivate_transfer_or_key_rotation_without_yes_asks_first_and_agent_gateway_has_no_yes() {
        assert!(
            IdentityCommand::Deactivate {
                id: "i-1".to_owned(),
                yes: false
            }
            .asks_first()
        );
        assert!(
            !IdentityCommand::Deactivate {
                id: "i-1".to_owned(),
                yes: true
            }
            .asks_first()
        );
        let transfer = |yes| IdentityCommand::Transfer {
            id: "i-1".to_owned(),
            file: PathBuf::from("transfer.json"),
            yes,
        };
        assert!(transfer(false).asks_first());
        assert!(!transfer(true).asks_first());
        let rotate = |yes| IdentityCommand::RotateKeys {
            id: "i-1".to_owned(),
            file: None,
            yes,
        };
        assert!(rotate(false).asks_first());
        assert!(!rotate(true).asks_first());
        assert!(Cli::try_parse_from(["fabric", "agent-stream", "identities", "rotate-keys", "i-1", "--yes"]).is_ok());
        assert!(
            Cli::try_parse_from(["fabric", "agent-gateway", "identities", "rotate-keys", "i-1", "--yes"]).is_err(),
            "Agent Gateway's identities rotate-keys keeps its flags"
        );
        assert!(!IdentityCommand::History { id: "i-1".to_owned() }.asks_first());
        assert!(Cli::try_parse_from(["fabric", "agent-stream", "identities", "deactivate", "i-1", "--yes"]).is_ok());
        assert!(
            Cli::try_parse_from([
                "fabric",
                "agent-stream",
                "identities",
                "transfer",
                "i-1",
                "--file",
                "t.json",
                "--yes"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from(["fabric", "agent-gateway", "identities", "deactivate", "i-1", "--yes"]).is_err(),
            "Agent Gateway's identities deactivate keeps its flags"
        );
        assert!(
            Cli::try_parse_from([
                "fabric",
                "agent-gateway",
                "identities",
                "transfer",
                "i-1",
                "--file",
                "t.json",
                "--yes"
            ])
            .is_err(),
            "Agent Gateway's identities transfer keeps its flags"
        );
    }
}
