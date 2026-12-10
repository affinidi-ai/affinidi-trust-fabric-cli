//! `fabric agent-stream policies`: the Rego policy definitions of an Agent
//! Stream, run through the policy commands Agent Gateway uses.

use std::path::PathBuf;

use clap::{Subcommand, ValueEnum};

use crate::commands::{self};

#[derive(Debug, Subcommand)]
pub enum PolicyCommand {
    /// List policy definitions.
    List,
    /// Get a policy definition by ID.
    Get {
        /// Policy definition ID (see `fabric agent-stream policies list`).
        policy_id: String,
    },
    /// Create a policy definition from a Rego file.
    ///
    /// The file holds Rego source, not JSON, and must declare the package of
    /// its --policy-type: `package agentstream.policy` for `appliance`,
    /// `package llm.policy` for `llm`, or `package ide.policy` for `ide`.
    /// Agent Stream refuses any other package. The new policy is enabled as
    /// soon as it is created. With --output json it prints the policy as
    /// stored, read back after the create, so `created_at` is filled in; if
    /// that read fails, it prints the create answer with a warning.
    #[command(after_long_help = CREATE_EXAMPLES)]
    Create {
        /// ID for the new policy definition, used to refer to it from other
        /// commands.
        #[arg(long)]
        id: String,
        /// Human-readable name.
        #[arg(long)]
        name: String,
        /// What the policy is for.
        #[arg(long, default_value = "")]
        description: String,
        /// What the policy applies to. It cannot be changed after creation.
        #[arg(long, value_enum)]
        policy_type: PolicyType,
        /// File holding the policy's Rego source.
        #[arg(long)]
        policy_file: PathBuf,
    },
    /// Replace a policy definition from a JSON document.
    ///
    /// The document replaces the stored definition. Its `id` must match
    /// POLICY_ID and its `policy_type` cannot change. Editing a policy that is
    /// enforced appliance-wide also needs the policies.publish permission.
    /// Start from the output of `fabric agent-stream policies get <policy-id>
    /// --output json`, where the Rego source is the `policy` field, as a
    /// string.
    Update {
        /// Policy definition ID.
        policy_id: String,
        /// Complete policy definition JSON. Use '-' to read from standard
        /// input.
        #[arg(short, long)]
        file: PathBuf,
    },
    /// Delete a policy definition and all of its saved versions.
    ///
    /// The command asks for confirmation first unless you pass --yes. The
    /// saved versions that `policies versions` lists are deleted with the
    /// policy, so none can be restored afterwards. Agent Stream does not
    /// check whether anything still uses the policy. A
    /// Surface that enforces the policy then refuses its requests, because
    /// Agent Stream denies a request when a policy the Surface enforces is
    /// gone. When the policy is enforced appliance-wide, Agent Stream then
    /// refuses every request of that policy type, on every Surface. To see
    /// what uses it, run `fabric agent-stream policies impact <policy-id>`
    /// first.
    #[command(after_long_help = DELETE_EXAMPLES)]
    Delete {
        /// Policy definition ID.
        policy_id: String,
        /// Skip the confirmation prompt. Required when running non-interactively.
        #[arg(short, long)]
        yes: bool,
    },
    /// List the saved versions of a policy definition.
    ///
    /// Newest first, each with its number, content hash, time, author and
    /// note.
    Versions {
        /// Policy definition ID.
        policy_id: String,
    },
    /// Show what uses a policy definition.
    ///
    /// The answer counts each kind of object that uses the policy: LLM and
    /// IDE Surfaces in `pipes`, fabric surfaces in `surfaces`, and Trust
    /// Fabric connections in `gateways`. `globally_enforced` says whether the
    /// policy is enforced appliance-wide, and `global_types` lists the policy
    /// types that enforce it so. `total` adds up the three counts and the
    /// number of those types.
    Impact {
        /// Policy definition ID.
        policy_id: String,
    },
}

/// What an Agent Stream policy definition applies to.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum PolicyType {
    /// The whole Agent Stream, checked before any Surface policy.
    Appliance,
    /// LLM Surfaces.
    Llm,
    /// IDE Surfaces.
    Ide,
}

/// Examples shown at the bottom of `policies create --help`.
const CREATE_EXAMPLES: &str = r#"Examples:
  Create a policy for LLM Surfaces from a Rego file that declares
  `package llm.policy`:
    fabric agent-stream policies create --id block-pii --name "Block PII" \
      --policy-type llm --policy-file block-pii.rego

  See what uses it before changing or deleting it:
    fabric agent-stream policies impact block-pii"#;

/// Examples shown at the bottom of `policies delete --help`.
const DELETE_EXAMPLES: &str = r#"Examples:
  See what uses the policy, then delete it after the prompt:
    fabric agent-stream policies impact block-pii
    fabric agent-stream policies delete block-pii

  Delete it from a script, with no prompt:
    fabric agent-stream policies delete block-pii --yes"#;

impl PolicyCommand {
    /// Whether this is a delete that asks for confirmation first, because
    /// --yes was not given.
    pub(crate) fn asks_before_deleting(&self) -> bool {
        matches!(self, Self::Delete { yes: false, .. })
    }
}

impl commands::SharedCommand {
    /// The shared form of an Agent Stream policy command, which remembers
    /// whether a delete asks for confirmation first.
    pub(crate) fn policies(command: PolicyCommand) -> Self {
        Self::Policies {
            ask_first: command.asks_before_deleting(),
            command: command.into(),
        }
    }
}

impl From<PolicyType> for commands::PolicyType {
    fn from(policy_type: PolicyType) -> Self {
        match policy_type {
            PolicyType::Appliance => Self::Appliance,
            PolicyType::Llm => Self::Llm,
            PolicyType::Ide => Self::Ide,
        }
    }
}

impl From<PolicyCommand> for commands::PolicyCommand {
    fn from(command: PolicyCommand) -> Self {
        match command {
            PolicyCommand::List => Self::List,
            PolicyCommand::Get { policy_id } => Self::Get { policy_id },
            PolicyCommand::Create {
                id,
                name,
                description,
                policy_type,
                policy_file,
            } => Self::Create {
                id,
                name,
                description,
                policy_type: policy_type.into(),
                policy_file,
            },
            PolicyCommand::Update { policy_id, file } => Self::Update { policy_id, file },
            PolicyCommand::Delete { policy_id, .. } => Self::Delete { policy_id },
            PolicyCommand::Versions { policy_id } => Self::Versions { policy_id },
            PolicyCommand::Impact { policy_id } => Self::Impact { policy_id },
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;
    use crate::{
        agent_stream::test_support::{scripted_agent_stream, start_lines},
        client::GatewayClient,
        commands::{self, Cli, Output, SharedCommand, run_shared},
    };

    const TOKEN: &str = "aspat_test";

    /// What Agent Stream answers a create with: the request as sent.
    const CREATE_ANSWER: &str = r#"{"id":"p-1","name":"Block PII","policy_type":"llm","created_at":""}"#;
    /// The same policy as stored.
    const STORED: &str =
        r#"{"id":"p-1","name":"Block PII","policy_type":"llm","created_at":"2026-12-01T10:00:00Z","version":1}"#;

    fn create_command(rego: &tempfile::NamedTempFile) -> PolicyCommand {
        PolicyCommand::Create {
            id: "p-1".to_owned(),
            name: "Block PII".to_owned(),
            description: String::new(),
            policy_type: PolicyType::Llm,
            policy_file: rego.path().to_path_buf(),
        }
    }

    fn create(rego: &tempfile::NamedTempFile) -> SharedCommand {
        SharedCommand::policies(create_command(rego))
    }

    fn rego_file() -> tempfile::NamedTempFile {
        let rego = tempfile::NamedTempFile::new().expect("temp file");
        std::fs::write(rego.path(), "package llm.policy\n").expect("write the Rego source");
        rego
    }

    fn client(host: String) -> GatewayClient {
        GatewayClient::for_agent_stream(host, TOKEN).expect("client")
    }

    fn parses(words: &[&str]) -> bool {
        Cli::try_parse_from(
            ["fabric", "agent-stream", "policies"]
                .into_iter()
                .chain(words.iter().copied()),
        )
        .is_ok()
    }

    #[test]
    fn create_needs_one_of_the_agent_stream_policy_types() {
        let create = ["create", "--id", "p-1", "--name", "P", "--policy-file", "p.rego"];
        let with_type = |policy_type: &'static str| {
            let mut words = create.to_vec();
            words.extend(["--policy-type", policy_type]);
            words
        };

        assert!(!parses(&create), "--policy-type has no default");
        for policy_type in ["appliance", "llm", "ide"] {
            assert!(parses(&with_type(policy_type)), "{policy_type}");
        }
        for policy_type in ["gateway", "agent-surface"] {
            assert!(!parses(&with_type(policy_type)), "{policy_type} is an Agent Gateway type");
        }
    }

    #[test]
    fn only_a_delete_without_yes_asks_first_and_agent_gateway_has_no_yes() {
        let delete = |yes| PolicyCommand::Delete {
            policy_id: "p-1".to_owned(),
            yes,
        };

        assert!(delete(false).asks_before_deleting());
        assert!(!delete(true).asks_before_deleting());
        assert!(!PolicyCommand::Get { policy_id: "p-1".to_owned() }.asks_before_deleting());
        assert!(parses(&["delete", "p-1", "--yes"]));
        assert!(
            Cli::try_parse_from(["fabric", "agent-gateway", "policies", "delete", "p-1", "--yes"]).is_err(),
            "Agent Gateway's policies delete keeps its flags"
        );
    }

    #[tokio::test]
    async fn create_sends_the_agent_stream_policy_type_and_the_rego_source() {
        let rego = tempfile::NamedTempFile::new().expect("temp file");
        std::fs::write(rego.path(), "package llm.policy\n").expect("write the Rego source");
        let (host, requests) =
            scripted_agent_stream(vec![("POST /api/v1/policy-definitions", "HTTP/1.1 201 Created", r#"{"id":"p-1"}"#)])
                .await;

        run_shared(
            &client(host),
            SharedCommand::policies(PolicyCommand::Create {
                id: "p-1".to_owned(),
                name: "Block PII".to_owned(),
                description: String::new(),
                policy_type: PolicyType::Llm,
                policy_file: rego.path().to_path_buf(),
            }),
            Output::Json,
        )
        .await
        .expect("create");

        let requests = requests.lock().unwrap();
        let body: serde_json::Value = serde_json::from_str(
            requests[0]
                .split_once("\r\n\r\n")
                .expect("a body")
                .1,
        )
        .expect("JSON body");
        assert_eq!(body["policy_type"], "llm");
        assert_eq!(body["policy"], "package llm.policy\n");
        assert_eq!(body["enabled"], true);
    }

    /// What `policies create --output json` prints with `client`: the value
    /// the shared runner hands to the printer.
    async fn created_json(client: &GatewayClient) -> serde_json::Value {
        let rego = rego_file();
        commands::run_policies(client, create_command(&rego).into(), Output::Json)
            .await
            .expect("create")
    }

    #[tokio::test]
    async fn create_with_json_output_prints_the_stored_policy_on_both_products() {
        for product_client in
            [client as fn(String) -> GatewayClient, |host| GatewayClient::new(host, "agpat_test").expect("client")]
        {
            let (host, requests) = scripted_agent_stream(vec![
                ("POST /api/v1/policy-definitions", "HTTP/1.1 201 Created", CREATE_ANSWER),
                ("GET /api/v1/policy-definitions/p-1", "HTTP/1.1 200 OK", STORED),
            ])
            .await;

            let shown = created_json(&product_client(host)).await;

            assert_eq!(shown["created_at"], "2026-12-01T10:00:00Z");
            assert_eq!(shown["version"], 1);
            assert_eq!(
                start_lines(&requests),
                ["POST /api/v1/policy-definitions HTTP/1.1", "GET /api/v1/policy-definitions/p-1 HTTP/1.1"]
            );
        }
    }

    #[tokio::test]
    async fn create_with_table_output_sends_only_the_create() {
        let (host, requests) = scripted_agent_stream(vec![
            ("POST /api/v1/policy-definitions", "HTTP/1.1 201 Created", CREATE_ANSWER),
            ("GET /api/v1/policy-definitions/p-1", "HTTP/1.1 200 OK", STORED),
        ])
        .await;
        let rego = rego_file();

        run_shared(&client(host), create(&rego), Output::Table)
            .await
            .expect("create");

        assert_eq!(start_lines(&requests), ["POST /api/v1/policy-definitions HTTP/1.1"]);
    }

    #[tokio::test]
    async fn a_create_answer_that_has_its_created_at_is_printed_without_a_read_back() {
        let (host, requests) = scripted_agent_stream(vec![
            ("POST /api/v1/policy-definitions", "HTTP/1.1 201 Created", STORED),
            ("GET /api/v1/policy-definitions/p-1", "HTTP/1.1 200 OK", STORED),
        ])
        .await;

        let shown = created_json(&client(host)).await;

        assert_eq!(shown, serde_json::from_str::<serde_json::Value>(STORED).unwrap());
        assert_eq!(start_lines(&requests), ["POST /api/v1/policy-definitions HTTP/1.1"]);
    }

    #[tokio::test]
    async fn a_failed_read_back_still_succeeds_with_the_create_answer() {
        let (host, requests) = scripted_agent_stream(vec![
            ("POST /api/v1/policy-definitions", "HTTP/1.1 201 Created", CREATE_ANSWER),
            ("GET /api/v1/policy-definitions/p-1", "HTTP/1.1 403 Forbidden", r#"{"error":"Insufficient permissions"}"#),
        ])
        .await;

        let shown = created_json(&client(host)).await;

        assert_eq!(shown, serde_json::from_str::<serde_json::Value>(CREATE_ANSWER).unwrap());
        assert_eq!(start_lines(&requests).len(), 2);
    }

    #[tokio::test]
    async fn each_other_command_reaches_its_policy_route() {
        let (host, requests) = scripted_agent_stream(vec![
            ("GET /api/v1/policy-definitions/p-1/versions", "HTTP/1.1 200 OK", "[]"),
            ("GET /api/v1/policy-definitions/p-1/impact", "HTTP/1.1 200 OK", r#"{"pipes":0,"global_types":[]}"#),
            ("GET /api/v1/policy-definitions/p-1", "HTTP/1.1 200 OK", r#"{"id":"p-1"}"#),
            ("PUT /api/v1/policy-definitions/p-1", "HTTP/1.1 200 OK", r#"{"id":"p-1"}"#),
            ("DELETE /api/v1/policy-definitions/p-1", "HTTP/1.1 204 No Content", ""),
            ("GET /api/v1/policy-definitions", "HTTP/1.1 200 OK", "[]"),
        ])
        .await;
        let client = client(host);
        let document = tempfile::NamedTempFile::new().expect("temp file");
        std::fs::write(document.path(), r#"{"id":"p-1"}"#).expect("write the document");
        let id = || "p-1".to_owned();

        for command in [
            PolicyCommand::List,
            PolicyCommand::Get { policy_id: id() },
            PolicyCommand::Update {
                policy_id: id(),
                file: document.path().to_path_buf(),
            },
            PolicyCommand::Versions { policy_id: id() },
            PolicyCommand::Impact { policy_id: id() },
            PolicyCommand::Delete { policy_id: id(), yes: true },
        ] {
            run_shared(&client, SharedCommand::policies(command), Output::Json)
                .await
                .expect("the command succeeds");
        }

        assert_eq!(
            start_lines(&requests),
            [
                "GET /api/v1/policy-definitions HTTP/1.1",
                "GET /api/v1/policy-definitions/p-1 HTTP/1.1",
                "PUT /api/v1/policy-definitions/p-1 HTTP/1.1",
                "GET /api/v1/policy-definitions/p-1/versions HTTP/1.1",
                "GET /api/v1/policy-definitions/p-1/impact HTTP/1.1",
                "DELETE /api/v1/policy-definitions/p-1 HTTP/1.1",
            ]
        );
    }
}
