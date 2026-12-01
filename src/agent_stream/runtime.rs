//! `fabric agent-stream runtime`: the Agent Stream's own runtime
//! configuration, run through the runtime commands Agent Gateway uses, with
//! the views Agent Stream serves and help that says what a reload rebuilds
//! there.

use clap::{Subcommand, ValueEnum};

use crate::commands;

#[derive(Debug, Subcommand)]
pub enum RuntimeCommand {
    /// Show one of the Agent Stream's read-only runtime configuration views.
    Show {
        #[arg(value_enum)]
        view: RuntimeView,
    },
    /// Rebuild the internal surface records and bind every listener again.
    ///
    /// Surfaces need no reload: one saved through this CLI or the dashboard
    /// applies at once. A full reload re-reads the internal surface records,
    /// which route appliance-to-appliance traffic, and the `listeners`,
    /// `routes` and `pipe_paths` sections of `agent-stream.json`, then binds
    /// every listener again, so requests in flight on a listener can be cut
    /// off. It does not re-read `config.toml` or any other configuration file;
    /// those need a restart. It can also persist housekeeping fixes, such as
    /// upgrading legacy `channel.policy` definitions.
    #[command(after_long_help = RELOAD_EXAMPLES)]
    Reload {
        /// Reload only this internal surface record, without binding any
        /// listener again. Takes a record id as a gateway's or connection
        /// point's `exposed_channels` lists it, not a Surface id. Agent Stream
        /// answers an id it has no record for with a 500 that says so.
        #[arg(long)]
        surface: Option<String>,
    },
}

/// Examples shown at the bottom of `runtime reload --help`.
const RELOAD_EXAMPLES: &str = r#"Examples:
  Apply an edit to the listeners, routes or pipe_paths of agent-stream.json:
    fabric agent-stream runtime reload

  Reload one internal surface record, by an id from exposed_channels:
    fabric agent-stream connection-points get <connection-point-id>
    fabric agent-stream runtime reload --surface <record-id>

Reading the result:
  A full reload prints channels_count, surfaces_count and is_fallback;
  surfaces_count is always 0 on Agent Stream. With --surface it prints the
  record's channel_name and is_fallback. Either one adds a warning when Agent
  Stream sends one. is_fallback true means the records could not be read and
  the last saved snapshot was used."#;

/// The views Agent Stream serves. It has no x402 payment policy, so the view
/// Agent Gateway has for it is not offered.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum RuntimeView {
    /// Listen addresses, the route prefixes of Surfaces (`pipe_path_prefix`)
    /// and of internal surface records (`channel_path_prefix`), and the OAuth
    /// callback route, as `agent-stream.json` sets them.
    #[value(name = "surface-routing")]
    SurfaceRouting,
    /// Inbound client-certificate (mTLS) authentication (`client_auth`).
    /// Read-only: it is set in `config.toml` and applied at startup.
    Networking,
}

impl From<RuntimeView> for commands::RuntimeView {
    fn from(view: RuntimeView) -> Self {
        match view {
            RuntimeView::SurfaceRouting => Self::SurfaceRouting,
            RuntimeView::Networking => Self::Networking,
        }
    }
}

impl From<RuntimeCommand> for commands::RuntimeCommand {
    fn from(command: RuntimeCommand) -> Self {
        match command {
            RuntimeCommand::Show { view } => Self::Show { view: view.into() },
            RuntimeCommand::Reload { surface } => Self::Reload { surface },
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
        commands::{Cli, Output, SharedCommand, run_shared},
    };

    const TOKEN: &str = "aspat_test";

    const SURFACE_ROUTING: &str = r#"{"available_listen_addresses":["https://stream.example:8443"],"available_outbound_listen_addresses":[],"channel_path_prefix":[],"pipe_path_prefix":[{"id":"llm","name":"LLM","prefix":"/llm"}],"oauth_callback_route":"/oauth/callback"}"#;
    const NETWORKING: &str = r#"{"client_auth":{"mode":"none"}}"#;
    const RELOADED: &str = r#"{"channels_count":2,"surfaces_count":0,"is_fallback":false}"#;
    const RELOADED_ONE: &str = r#"{"channel_name":"partner-link","is_fallback":false}"#;

    fn client(host: String) -> GatewayClient {
        GatewayClient::for_agent_stream(host, TOKEN).expect("client")
    }

    #[tokio::test]
    async fn each_command_reaches_its_runtime_route() {
        let (host, requests) = scripted_agent_stream(vec![
            ("GET /api/v1/config/surface-routing", "HTTP/1.1 200 OK", SURFACE_ROUTING),
            ("GET /api/v1/config/networking", "HTTP/1.1 200 OK", NETWORKING),
            ("POST /api/v1/config/reload", "HTTP/1.1 200 OK", RELOADED),
            ("POST /api/v1/config/reload/partner-link", "HTTP/1.1 200 OK", RELOADED_ONE),
        ])
        .await;
        let client = client(host);

        for command in [
            RuntimeCommand::Show {
                view: RuntimeView::SurfaceRouting,
            },
            RuntimeCommand::Show { view: RuntimeView::Networking },
            RuntimeCommand::Reload { surface: None },
            RuntimeCommand::Reload {
                surface: Some("partner-link".to_owned()),
            },
        ] {
            run_shared(&client, SharedCommand::Runtime(command.into()), Output::Json)
                .await
                .expect("the command succeeds");
        }

        assert_eq!(
            start_lines(&requests),
            [
                "GET /api/v1/config/surface-routing HTTP/1.1",
                "GET /api/v1/config/networking HTTP/1.1",
                "POST /api/v1/config/reload HTTP/1.1",
                "POST /api/v1/config/reload/partner-link HTTP/1.1",
            ]
        );
    }

    #[tokio::test]
    async fn an_unknown_record_keeps_agent_streams_error_and_asks_nothing_more() {
        let (host, requests) = scripted_agent_stream(vec![(
            "POST /api/v1/config/reload/ghost",
            "HTTP/1.1 500 Internal Server Error",
            r#"{"error":"Internal Server Error","details":"Failed to reload channel 'ghost': Surface with config_id 'ghost' not found in local storage"}"#,
        )])
        .await;

        let error = run_shared(
            &client(host),
            SharedCommand::Runtime(
                RuntimeCommand::Reload {
                    surface: Some("ghost".to_owned()),
                }
                .into(),
            ),
            Output::Json,
        )
        .await
        .expect_err("Agent Stream has no record 'ghost'");

        let text = format!("{error:#}");
        assert!(text.contains("config_id 'ghost' not found"), "{text}");
        assert_eq!(start_lines(&requests), ["POST /api/v1/config/reload/ghost HTTP/1.1"]);
    }

    #[test]
    fn show_offers_no_x402_view_since_agent_stream_has_none() {
        Cli::try_parse_from(["fabric", "agent-stream", "runtime", "show", "networking"]).expect("networking parses");
        Cli::try_parse_from(["fabric", "agent-stream", "runtime", "show", "surface-routing"])
            .expect("surface-routing parses");
        assert!(Cli::try_parse_from(["fabric", "agent-stream", "runtime", "show", "x402"]).is_err());
    }
}
