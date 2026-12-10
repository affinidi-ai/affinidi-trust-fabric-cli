//! `fabric agent-stream users`: the users of an Agent Stream, run through the
//! user commands Agent Gateway uses.

use std::path::PathBuf;

use clap::Subcommand;

use crate::commands::{self};

#[derive(Debug, Subcommand)]
pub enum UserCommand {
    /// List users.
    List,
    /// Get a user by ID.
    ///
    /// `integrations` is a reserved sibling route and returns the
    /// integration assignments rather than a user.
    Get {
        /// User's ID, as `list` prints it, not the username.
        user_id: String,
    },
    /// Update a user's role, status, or profile from a JSON document.
    ///
    /// Fields the document omits keep their current values. `role` is
    /// `administrator`, `poweruser` or `user`, and `status` is `new`,
    /// `approved` or `disabled`. Only an administrator can change a role or a
    /// status. Changing a user's role, or moving them out of `approved`, ends
    /// their active sessions. The ID `integrations` is refused: it is a
    /// reserved route, not a user.
    #[command(after_long_help = UPDATE_EXAMPLES)]
    Update {
        /// User's ID, as `list` prints it.
        user_id: String,
        /// JSON document carrying any of `role`, `status`, `first_name`,
        /// `last_name`, `email`, `department`, `job_title`.
        #[arg(short, long)]
        file: PathBuf,
    },
    /// Delete a user by ID.
    ///
    /// The command asks for confirmation first unless you pass --yes. The
    /// user's access tokens are revoked and their active sessions end. A user
    /// who signs in through an OpenID or SAML provider is not removed: Agent
    /// Stream keeps the record, disabled, and refuses their sign-ins through
    /// that provider. Table output then says `Disabled user` instead of
    /// `Deleted user`. With --output json the answer's `outcome` is `removed`
    /// or `kept`. Both need Agent Stream after v1.0.2: v1.0.2 and earlier send
    /// no outcome, so table output always says `Deleted user` and --output
    /// json prints `null`. Agent Stream refuses to delete an administrator or your own
    /// account. The ID `integrations` is refused: it is a reserved route, not
    /// a user.
    #[command(after_long_help = DELETE_EXAMPLES)]
    Delete {
        /// User's ID, as `list` prints it, not the username.
        user_id: String,
        /// Skip the confirmation prompt. Required when running non-interactively.
        #[arg(short, long)]
        yes: bool,
    },
}

/// Examples shown at the bottom of `users delete --help`.
const DELETE_EXAMPLES: &str = r#"Examples:
  Find the user's ID, then delete them after the prompt:
    fabric agent-stream users list
    fabric agent-stream users delete <user-id>

  Delete them from a script, with no prompt:
    fabric agent-stream users delete <user-id> --yes"#;

/// Examples shown at the bottom of `users update --help`.
const UPDATE_EXAMPLES: &str = r#"Examples:
  Approve a new user:
    echo '{"status": "approved"}' | fabric agent-stream users update \
      <user-id> --file -

  Make a user a power user and set their job title:
    fabric agent-stream users update <user-id> --file user.json
  where user.json is:
    {"role": "poweruser", "job_title": "Platform engineer"}

  Disable a user, which also ends their sessions:
    echo '{"status": "disabled"}' | fabric agent-stream users update \
      <user-id> --file -"#;

impl UserCommand {
    /// Whether this is a delete that asks for confirmation first, because
    /// --yes was not given.
    fn asks_before_deleting(&self) -> bool {
        matches!(self, Self::Delete { yes: false, .. })
    }
}

impl commands::SharedCommand {
    /// The shared form of an Agent Stream user command, which remembers
    /// whether a delete asks for confirmation first.
    pub(crate) fn users(command: UserCommand) -> Self {
        Self::Users {
            ask_first: command.asks_before_deleting(),
            command: command.into(),
        }
    }
}

impl From<UserCommand> for commands::UserCommand {
    fn from(command: UserCommand) -> Self {
        match command {
            UserCommand::List => Self::List,
            UserCommand::Get { user_id } => Self::Get { user_id },
            UserCommand::Update { user_id, file } => Self::Update { user_id, file },
            UserCommand::Delete { user_id, .. } => Self::Delete { user_id },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        agent_stream::test_support::{ScriptedPrompter, scripted_agent_stream, start_lines},
        client::GatewayClient,
        commands::{Output, SharedCommand, run_shared, run_shared_with},
    };

    const TOKEN: &str = "aspat_test";

    fn client(host: String) -> GatewayClient {
        GatewayClient::for_agent_stream(host, TOKEN).expect("client")
    }

    #[tokio::test]
    async fn each_command_reaches_its_user_route() {
        let user = r#"{"user_id":"u-1","username":"ada","role":"user","status":"approved"}"#;
        let (host, requests) = scripted_agent_stream(vec![
            ("GET /api/v1/users/u-1", "HTTP/1.1 200 OK", user),
            ("PUT /api/v1/users/u-1", "HTTP/1.1 200 OK", user),
            ("DELETE /api/v1/users/u-1", "HTTP/1.1 200 OK", r#"{"outcome":"kept"}"#),
            ("GET /api/v1/users", "HTTP/1.1 200 OK", "[]"),
        ])
        .await;
        let client = client(host);
        let update = tempfile::NamedTempFile::new().expect("temp file");
        std::fs::write(update.path(), r#"{"status":"approved"}"#).expect("write the document");

        for command in [
            UserCommand::List,
            UserCommand::Get { user_id: "u-1".to_owned() },
            UserCommand::Update {
                user_id: "u-1".to_owned(),
                file: update.path().to_path_buf(),
            },
            UserCommand::Delete {
                user_id: "u-1".to_owned(),
                yes: true,
            },
        ] {
            run_shared(&client, SharedCommand::users(command), Output::Json)
                .await
                .expect("the command succeeds");
        }

        assert_eq!(
            start_lines(&requests),
            [
                "GET /api/v1/users HTTP/1.1",
                "GET /api/v1/users/u-1 HTTP/1.1",
                "PUT /api/v1/users/u-1 HTTP/1.1",
                "DELETE /api/v1/users/u-1 HTTP/1.1",
            ]
        );
    }

    #[tokio::test]
    async fn update_refuses_the_reserved_integrations_route_and_names_the_agent_stream_api_command() {
        let (host, requests) = scripted_agent_stream(vec![]).await;

        let error = run_shared(
            &client(host),
            SharedCommand::users(UserCommand::Update {
                user_id: "integrations".to_owned(),
                file: PathBuf::from("/nonexistent/user.json"),
            }),
            Output::Table,
        )
        .await
        .expect_err("a PUT there replaces every user-integration assignment");

        assert_eq!(
            error.to_string(),
            "'integrations' is a reserved route, not a user id; use `fabric agent-stream api put \
             /v1/users/integrations --file <file>` to rewrite the assignments"
        );
        assert!(start_lines(&requests).is_empty());
    }

    #[tokio::test]
    async fn delete_refuses_the_reserved_integrations_route_and_sends_nothing() {
        let (host, requests) = scripted_agent_stream(vec![]).await;

        let error = run_shared(
            &client(host),
            SharedCommand::users(UserCommand::Delete {
                user_id: "integrations".to_owned(),
                yes: true,
            }),
            Output::Table,
        )
        .await
        .expect_err("the route answers only GET and PUT");

        assert_eq!(
            error.to_string(),
            "'integrations' is a reserved route, not a user id, so there is no user to delete"
        );
        assert!(start_lines(&requests).is_empty());
    }

    fn delete(yes: bool) -> SharedCommand {
        SharedCommand::users(UserCommand::Delete { user_id: "u-1".to_owned(), yes })
    }

    const USER_LIST: &str = r#"[{"user_id":"u-0","username":"grace"},{"user_id":"u-1","username":"ada"}]"#;

    /// The name comes from the user list: Agent Stream sends a
    /// `user.accessed` integration event for every read of one user's route.
    #[tokio::test]
    async fn a_declined_delete_names_the_user_from_the_list_and_sends_no_delete() {
        let (host, requests) = scripted_agent_stream(vec![("GET /api/v1/users", "HTTP/1.1 200 OK", USER_LIST)]).await;
        let mut prompter = ScriptedPrompter::answering(false);

        run_shared_with(&client(host.clone()), delete(false), Output::Table, &mut prompter)
            .await
            .expect("a declined delete is not an error");

        assert_eq!(prompter.questions, [format!("Delete user 'ada' (u-1) on {host}?")]);
        assert_eq!(prompter.aborted, ["Aborted. User 'u-1' was not deleted."]);
        assert_eq!(start_lines(&requests), ["GET /api/v1/users HTTP/1.1"]);
    }

    #[tokio::test]
    async fn a_delete_answered_yes_sends_the_delete_after_the_question() {
        let (host, requests) = scripted_agent_stream(vec![
            ("DELETE /api/v1/users/u-1", "HTTP/1.1 200 OK", r#"{"outcome":"removed"}"#),
            ("GET /api/v1/users", "HTTP/1.1 200 OK", USER_LIST),
        ])
        .await;
        let mut prompter = ScriptedPrompter::answering(true);

        run_shared_with(&client(host), delete(false), Output::Table, &mut prompter)
            .await
            .expect("delete");

        assert!(prompter.aborted.is_empty(), "{:?}", prompter.aborted);
        assert_eq!(start_lines(&requests), ["GET /api/v1/users HTTP/1.1", "DELETE /api/v1/users/u-1 HTTP/1.1"]);
    }

    #[tokio::test]
    async fn a_user_listed_under_id_is_named_too() {
        let (host, _) =
            scripted_agent_stream(vec![("GET /api/v1/users", "HTTP/1.1 200 OK", r#"[{"id":"u-1","username":"ada"}]"#)])
                .await;
        let mut prompter = ScriptedPrompter::answering(false);

        run_shared_with(&client(host.clone()), delete(false), Output::Table, &mut prompter)
            .await
            .expect("a declined delete is not an error");

        assert_eq!(prompter.questions, [format!("Delete user 'ada' (u-1) on {host}?")]);
    }

    #[tokio::test]
    async fn a_user_the_list_lacks_is_named_by_id() {
        let (host, _) = scripted_agent_stream(vec![("GET /api/v1/users", "HTTP/1.1 200 OK", "[]")]).await;
        let mut prompter = ScriptedPrompter::answering(false);

        run_shared_with(&client(host.clone()), delete(false), Output::Table, &mut prompter)
            .await
            .expect("a declined delete is not an error");

        assert_eq!(prompter.questions, [format!("Delete user u-1 on {host}?")]);
    }

    #[tokio::test]
    async fn a_delete_with_yes_sends_the_delete_without_asking() {
        let (host, requests) =
            scripted_agent_stream(vec![("DELETE /api/v1/users/u-1", "HTTP/1.1 200 OK", r#"{"outcome":"kept"}"#)]).await;
        let mut prompter = ScriptedPrompter::answering(false);

        run_shared_with(&client(host), delete(true), Output::Table, &mut prompter)
            .await
            .expect("delete");

        assert!(prompter.questions.is_empty(), "{:?}", prompter.questions);
        assert_eq!(start_lines(&requests), ["DELETE /api/v1/users/u-1 HTTP/1.1"]);
    }
}
