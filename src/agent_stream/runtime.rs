//! `fabric agent-stream runtime`: the Agent Stream's own runtime
//! configuration, run through the runtime commands Agent Gateway uses, with
//! the views Agent Stream serves, a confirmation before a full reload, and
//! help that says what a reload rebuilds there.

use clap::{Subcommand, ValueEnum};

use crate::commands::{self, SharedCommand};

#[derive(Debug, Subcommand)]
pub enum RuntimeCommand {
    /// Show one of the Agent Stream's read-only runtime configuration views.
    ///
    /// An access token with its own scope list needs pipes.view for
    /// surface-routing and settings.view for networking.
    Show {
        #[arg(value_enum)]
        view: RuntimeView,
    },
    /// Rebuild the Fabric surfaces and bind every listener again.
    ///
    /// Surfaces need no reload: one saved through this CLI or the dashboard
    /// applies at once. A full reload re-reads the Fabric surfaces, which
    /// serve what peer appliances forward over the Trust Fabric, and the
    /// `listeners`, `routes` and `pipe_paths` sections of `agent-stream.json`,
    /// then binds every listener again, so requests in flight on a listener
    /// can be cut off. It asks for confirmation first unless you pass --yes,
    /// and without a terminal to ask on it is refused, so pass --yes. It does
    /// not re-read `config.toml` or any other configuration file; those need a
    /// restart. It can also persist housekeeping fixes, such as upgrading
    /// legacy `channel.policy` definitions. It needs the config.reload
    /// permission, which only administrators have by default.
    #[command(after_long_help = RELOAD_EXAMPLES)]
    Reload {
        /// Reload only this Fabric surface, without binding any listener
        /// again, so it asks nothing first. Takes an id as a connection's or
        /// connection point's `exposed_channels` lists it, not a surface id.
        /// Agent Stream answers an id it has no Fabric surface for with a 500
        /// that says so.
        #[arg(long)]
        surface: Option<String>,
        /// Skip the confirmation prompt of a full reload. Required when running
        /// non-interactively. A --surface reload never asks.
        #[arg(short, long)]
        yes: bool,
    },
}

/// Examples shown at the bottom of `runtime reload --help`.
const RELOAD_EXAMPLES: &str = r#"Examples:
  Apply an edit to the listeners, routes or pipe_paths of agent-stream.json,
  after the prompt:
    fabric agent-stream runtime reload

  The same from a script, with no prompt:
    fabric agent-stream runtime reload --yes

  Reload one Fabric surface, by an id from a connection's exposed_channels:
    fabric agent-stream connections get <connection-id>
    fabric agent-stream runtime reload --surface <fabric-surface-id>

Reading the result:
  A full reload prints channels_count, surfaces_count and is_fallback;
  surfaces_count is always 0 on Agent Stream. With --surface it prints the
  Fabric surface's channel_name and is_fallback. Either one adds a warning
  when Agent Stream sends one. is_fallback true means the Fabric surfaces
  could not be read and the last saved snapshot was used."#;

/// The views Agent Stream serves. It has no x402 payment policy, so the view
/// Agent Gateway has for it is not offered.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum RuntimeView {
    /// Listen addresses, the route prefixes of Surfaces (`pipe_path_prefix`)
    /// and of Fabric surfaces (`channel_path_prefix`), and the OAuth callback
    /// route, as saved in `agent-stream.json`. An edit shows here at once, but
    /// applies only after `runtime reload`, or for the OAuth callback route a
    /// restart.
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
            RuntimeCommand::Reload { surface, .. } => Self::Reload { surface },
        }
    }
}

impl SharedCommand {
    /// The shared command for `command`, which asks first when it is a full
    /// reload without --yes.
    pub(crate) fn runtime(command: RuntimeCommand) -> Self {
        Self::Runtime {
            ask_first: matches!(command, RuntimeCommand::Reload { surface: None, yes: false }),
            command: command.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;
    use crate::{
        agent_stream::test_support::{ScriptedPrompter, scripted_agent_stream, start_lines},
        client::GatewayClient,
        commands::{Cli, Output, run_shared, run_shared_with},
    };

    const TOKEN: &str = "aspat_test";

    const SURFACE_ROUTING: &str = r#"{"available_listen_addresses":["https://stream.example:8443"],"available_outbound_listen_addresses":[],"channel_path_prefix":[],"pipe_path_prefix":[{"id":"llm","name":"LLM","prefix":"/llm"}],"oauth_callback_route":"/oauth/callback"}"#;
    /// What Agent Stream answers with when direct client certificates are off.
    const NETWORKING: &str = r#"{"client_auth":{"direct":"disabled","trusted_proxies":[],"forwarded_header":{"format":"envoy_xfcc","header_name":"x-forwarded-client-cert"}}}"#;
    const RELOADED: &str = r#"{"channels_count":2,"surfaces_count":0,"is_fallback":false}"#;
    const RELOADED_ONE: &str = r#"{"channel_name":"partner-link","is_fallback":false}"#;

    fn client(host: String) -> GatewayClient {
        GatewayClient::for_agent_stream(host, TOKEN).expect("client")
    }

    fn full_reload(yes: bool) -> RuntimeCommand {
        RuntimeCommand::Reload { surface: None, yes }
    }

    fn reload_of(surface: &str) -> RuntimeCommand {
        RuntimeCommand::Reload {
            surface: Some(surface.to_owned()),
            yes: false,
        }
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
            full_reload(true),
            reload_of("partner-link"),
        ] {
            run_shared(&client, SharedCommand::runtime(command), Output::Json)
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
    async fn a_declined_full_reload_names_the_host_and_sends_nothing() {
        let (host, requests) = scripted_agent_stream(vec![]).await;
        let mut prompter = ScriptedPrompter::answering(false);

        run_shared_with(&client(host.clone()), SharedCommand::runtime(full_reload(false)), Output::Json, &mut prompter)
            .await
            .expect("a declined reload is not an error");

        assert_eq!(
            prompter.questions,
            [format!(
                "Rebuild the Fabric surfaces and bind every listener again on {host}? Requests in flight can be cut off."
            )]
        );
        assert_eq!(prompter.aborted, ["Aborted. Nothing was reloaded."]);
        assert!(start_lines(&requests).is_empty());
    }

    #[tokio::test]
    async fn a_full_reload_answered_yes_sends_the_reload() {
        let (host, requests) =
            scripted_agent_stream(vec![("POST /api/v1/config/reload", "HTTP/1.1 200 OK", RELOADED)]).await;
        let mut prompter = ScriptedPrompter::answering(true);

        run_shared_with(&client(host), SharedCommand::runtime(full_reload(false)), Output::Json, &mut prompter)
            .await
            .expect("reload");

        assert_eq!(prompter.questions.len(), 1);
        assert_eq!(start_lines(&requests), ["POST /api/v1/config/reload HTTP/1.1"]);
    }

    #[test]
    fn only_a_full_reload_without_yes_asks_first() {
        let asks = |command| matches!(SharedCommand::runtime(command), SharedCommand::Runtime { ask_first: true, .. });

        assert!(asks(full_reload(false)));
        assert!(!asks(full_reload(true)));
        assert!(!asks(reload_of("partner-link")));
        assert!(!asks(RuntimeCommand::Show { view: RuntimeView::Networking }));
    }

    #[test]
    fn a_full_reload_without_yes_is_refused_with_no_terminal() {
        // Test runs have no terminal on standard input.
        let error = SharedCommand::runtime(full_reload(false))
            .refuse_unconfirmed_removal()
            .expect_err("no terminal to ask on");

        assert_eq!(
            error.to_string(),
            "refusing to reload 'every listener' without confirmation in a non-interactive session; pass --yes to skip \
             the prompt"
        );
        SharedCommand::runtime(full_reload(true))
            .refuse_unconfirmed_removal()
            .expect("--yes skips the prompt");
        SharedCommand::runtime(reload_of("partner-link"))
            .refuse_unconfirmed_removal()
            .expect("a single reload never asks");
    }

    #[tokio::test]
    async fn an_unknown_fabric_surface_keeps_agent_streams_error_and_asks_nothing_more() {
        let (host, requests) = scripted_agent_stream(vec![(
            "POST /api/v1/config/reload/ghost",
            "HTTP/1.1 500 Internal Server Error",
            r#"{"error":"Internal Server Error","details":"Failed to reload channel 'ghost': Surface with config_id 'ghost' not found in local storage"}"#,
        )])
        .await;

        let error = run_shared(&client(host), SharedCommand::runtime(reload_of("ghost")), Output::Json)
            .await
            .expect_err("Agent Stream has no Fabric surface 'ghost'");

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

    #[test]
    fn reload_takes_yes_and_agent_gateways_reload_keeps_its_flags() {
        Cli::try_parse_from(["fabric", "agent-stream", "runtime", "reload", "--yes"]).expect("--yes parses");
        Cli::try_parse_from(["fabric", "agent-stream", "runtime", "reload", "--surface", "s-1", "--yes"])
            .expect("--yes with --surface parses");
        assert!(
            Cli::try_parse_from(["fabric", "agent-gateway", "runtime", "reload", "--yes"]).is_err(),
            "Agent Gateway's runtime reload keeps its flags"
        );
    }
}
