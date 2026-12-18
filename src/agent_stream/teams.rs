//! `fabric agent-stream teams`: the Teams of an Agent Stream, which group
//! Members under a shared budget.

use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::{ArgGroup, Args, Subcommand};
use reqwest::{Method, StatusCode};
use serde_json::{Map, Value, json};

use super::{
    members::{self, MEMBERS, identifiers_of, is_identifier, parse_identifier, same_identifier},
    records::{
        self, Kind, Limit, LimitChanges, LimitsReport, Status, check_fields, known_names, listed, present, text_field,
    },
    usage_columns,
};
use crate::{
    client::{
        GatewayClient, pretty_json_for_terminal, response_status, sanitize_for_terminal, sanitize_whole, status_error,
    },
    commands::{
        AtTheTerminal, Output, Prompter, ask_first, describe_target, entity_path, print_list, print_outcome, read_json,
        refuse_without_terminal,
    },
    confirmation::stream_confirmation_line,
    surface_validate::Change,
    tables::{self, Scope, format_rows},
};

/// Where Agent Stream serves its teams.
const TEAMS: Kind = Kind {
    path: "/v1/teams",
    noun: "team",
    short: "team",
    group: "teams",
    kept: &["monthly_budget_usd", "monthly_token_cap"],
    limits: &["monthly_budget_usd", "monthly_token_cap"],
    set_by_agent_stream: records::MEMBER_AND_TEAM_SET_BY_AGENT_STREAM,
    get_prints_only_json: false,
};

/// The top-level fields of an Agent Stream team, as Agent Stream stores and
/// returns it.
const TEAM_FIELDS: [&str; 12] = [
    "id",
    "name",
    "description",
    "status",
    "system",
    "tenant_id",
    "test_fixture",
    "monthly_budget_usd",
    "monthly_token_cap",
    "members",
    "created_at",
    "updated_at",
];

/// How a member is named on the command line, for help and errors.
const MEMBER_REF_HELP: &str = "Member: its id, or one of its identifiers written as for `members create`, such as \
                               email:ada@example.com or api_key:billing-job";

#[derive(Debug, Subcommand)]
pub enum TeamCommand {
    /// List teams.
    ///
    /// Shows each team's id, name, status, number of members, and when it was
    /// last saved. Agent Stream leaves deleted teams out. Use --output json
    /// for the whole teams, member ids and caps included.
    #[command(after_long_help = LIST_EXAMPLES)]
    List,
    /// Get a team by id: the whole JSON document Agent Stream keeps, then, in
    /// table output, a table of its members.
    ///
    /// Agent Stream keeps only member ids on a team, so the members table
    /// comes from `members list`: it shows each member's name, status, and
    /// identifiers, and "(not listed)" for a member that is deleted or not
    /// visible to you. When the members can't be read, a warning says why and
    /// the table shows only each member's id. --output json prints the team
    /// document only. A deleted team is still returned, with `status` set to
    /// `deleted`.
    #[command(after_long_help = GET_EXAMPLES)]
    Get {
        /// Id of the team (see `fabric agent-stream teams list`).
        id: String,
    },
    /// Create a team from flags or a complete JSON document.
    ///
    /// With flags, --name is required, and each --member adds one member. A
    /// member named by an identifier is looked up in `members list`, and the
    /// command stops, sending nothing, when the identifier matches no member
    /// or more than one. With --file, the document is sent as it is, apart
    /// from `id`: Agent Stream gives every new team an id of its own, so the
    /// CLI sends an empty one and any id in the file is replaced.
    ///
    /// Before the token or the team is sent, the CLI checks the team as Agent
    /// Stream would: a name, no member twice, and only field names Agent Stream
    /// knows. A budget or token cap in --file is refused: set them with
    /// `teams set-limits` once the team exists. Agent Stream refuses a member
    /// that is deleted or not visible to you.
    ///
    /// --dry-run prints the team and sends nothing; it needs a saved login
    /// only to look up members named by identifier. With --output json it
    /// prints the same preview as `update --dry-run`. Table output prints the
    /// new team's id; --output json prints the team Agent Stream answered
    /// with.
    #[command(after_long_help = CREATE_EXAMPLES)]
    Create(CreateArgs),
    /// Change a team's name, description, or status, or replace it with a
    /// JSON document.
    ///
    /// The CLI reads the team, applies the change on this machine, and checks
    /// it as `create` does. It then reads the team again, stops if it was
    /// saved meanwhile, and otherwise sends the whole team, so its members,
    /// budget, and token cap stay as they are; `set-limits` changes the
    /// budget and token cap. Agent Stream has no version
    /// check, so a save that lands in the short gap between that last read
    /// and the send is still overwritten. A change that leaves the team as it
    /// is sends nothing. Use `add-member` and `remove-member` for members.
    /// When someone else saved the team meanwhile, run a flag change again;
    /// for --file, start again from a fresh `teams get <id> --output json`.
    ///
    /// --file replaces the whole team, its member list included. It must hold
    /// the `updated_at` the team has now, so start it from `teams get <id>
    /// --output json`, since table output adds a members table; a copy read
    /// before another save is refused. Its `created_at`,
    /// `updated_at`, `tenant_id`, `system`, and `test_fixture` are replaced
    /// with the stored ones, with a note for each that differed. Its budget
    /// and token cap must match the stored ones, and any it leaves out are
    /// kept; change them with `set-limits`. A deleted team can't be changed.
    ///
    /// Table output lists each changed field; --output json prints the team as
    /// Agent Stream answered the save. --dry-run shows the changes, or
    /// with --output json the changes and the whole new team, and saves
    /// nothing.
    #[command(after_long_help = UPDATE_EXAMPLES)]
    Update(UpdateArgs),
    /// Show a team's monthly budget and token cap, how much of them it has
    /// used this month, and what each of its members has used.
    ///
    /// The team's spend and tokens count from the 1st of the month (UTC). A
    /// member's spend and tokens count all its calls, in every team, over its
    /// own budget period, so together they can come to more than the team's.
    /// "none" means no limit is set; "none (stored as 0)" means the team
    /// stores 0, which Agent Stream also reads as no limit. Agent Stream leaves out a member this
    /// login can't see, and a note on standard error says how many were left
    /// out and that this login can't save the team's limits; the team's
    /// totals still count them. A disabled team gets a note too, since Agent
    /// Stream does not check its limits. A deleted team is refused, since
    /// Agent Stream no longer applies its limits. --output json prints Agent
    /// Stream's usage answer as it is.
    #[command(after_long_help = LIMITS_EXAMPLES)]
    Limits {
        /// Id of the team (see `fabric agent-stream teams list`).
        id: String,
    },
    /// Set or clear a team's monthly budget and token cap.
    ///
    /// Once a team has reached its budget or its token cap for the month,
    /// Agent Stream refuses its members' calls. It checks limits only on a
    /// surface whose `team_attribution` has `enabled` and `enforce` set, both
    /// off by default, and never for a disabled team. The budget, in US
    /// dollars, counts only the cost Agent Stream bills, so a spent budget
    /// refuses only calls on a platform key; a call on the caller's own key or
    /// the customer's stored key still runs. The token cap counts every token.
    /// Agent Stream checks a limit once per request, so a request already
    /// running when the limit is reached finishes and can go past it. Two
    /// Agent Stream instances serving at once can each spend up to a limit
    /// before seeing the other's spend.
    ///
    /// --clear removes a limit, so the team has none. 0 is refused, because
    /// Agent Stream reads it as no limit; use --clear for that.
    ///
    /// The CLI saves the change as `update` does: it reads the team, changes
    /// only its limits, reads it again and stops if it was saved meanwhile,
    /// and otherwise sends the whole team, its members included. Agent Stream
    /// refuses the save unless every member of the team still exists, belongs
    /// to no tenant other than the team's, and is visible to this login.
    /// Limits the team already has send nothing. A deleted team can't be
    /// changed. Table
    /// output lists each changed field; --output json prints the team as
    /// Agent Stream answered the save. --dry-run shows the changes, or with
    /// --output json the changes and the whole new team, and saves nothing.
    #[command(after_long_help = SET_LIMITS_EXAMPLES)]
    SetLimits(SetLimitsArgs),
    /// Delete a team.
    ///
    /// Its members stay, and only lose this team; its usage metrics are
    /// deleted. Agent Stream keeps the team, marked deleted. A built-in team,
    /// such as `anonymous`, can't be deleted; disable it with `teams update
    /// --status disabled`.
    ///
    /// The command asks for confirmation first unless you pass --yes. Without
    /// a terminal it refuses before sending anything unless --yes is given.
    #[command(after_long_help = DELETE_EXAMPLES)]
    Delete {
        /// Id of the team (see `fabric agent-stream teams list`).
        id: String,
        /// Skip the confirmation prompt. Required when running non-interactively.
        #[arg(short, long)]
        yes: bool,
    },
    /// Add a member to a team.
    ///
    /// The member is named by id or by identifier; an identifier that matches
    /// no member, or more than one, is refused before the team is changed. A
    /// member already in the team sends nothing. Agent Stream adds the member
    /// to the team as it is stored, so nothing else in the team is changed.
    /// A deleted team is refused, as `teams update` refuses it. Table output
    /// lists the team's members before and after. --dry-run shows the change
    /// and sends nothing.
    #[command(after_long_help = ADD_MEMBER_EXAMPLES)]
    AddMember(MemberChangeArgs),
    /// Remove a member from a team.
    ///
    /// The member is named as for `add-member`. A member not in the team
    /// sends nothing. The member itself is kept; delete it with `members
    /// delete` once it is in no team. A deleted team is refused. Table output
    /// lists the team's members before and after. --dry-run shows the change
    /// and sends nothing.
    #[command(after_long_help = REMOVE_MEMBER_EXAMPLES)]
    RemoveMember(MemberChangeArgs),
}

/// Examples shown at the bottom of `teams list --help`.
const LIST_EXAMPLES: &str = r#"Examples:
  List teams:
    fabric agent-stream teams list

  Print each team's id and name for a script:
    fabric agent-stream teams list --output json | jq -r '.[] | "\(.id) \(.name)"'"#;

/// Examples shown at the bottom of `teams get --help`.
const GET_EXAMPLES: &str = r#"Examples:
  Show a team and its members:
    fabric agent-stream teams get 0b7e4a52-0000-4000-8000-000000000001"#;

/// Examples shown at the bottom of `teams create --help`.
const CREATE_EXAMPLES: &str = r#"Examples:
  Create a team with two members, one named by email:
    fabric agent-stream teams create --name Research \
      --member email:ada@example.com \
      --member 6f1c2d3e-0000-4000-8000-000000000002

  Check a JSON document without sending it, then create it:
    fabric agent-stream teams create --file team.json --dry-run
    fabric agent-stream teams create --file team.json"#;

/// Examples shown at the bottom of `teams update --help`.
const UPDATE_EXAMPLES: &str = r#"Examples:
  Rename a team:
    fabric agent-stream teams update 0b7e4a52-0000-4000-8000-000000000001 --name "Applied research"

  Disable a team, after a dry run:
    fabric agent-stream teams update 0b7e4a52-0000-4000-8000-000000000001 \
      --status disabled --dry-run"#;

/// Examples shown at the bottom of `teams limits --help`.
const LIMITS_EXAMPLES: &str = r#"Examples:
  Show a team's limits and this month's usage:
    fabric agent-stream teams limits 0b7e4a52-0000-4000-8000-000000000001

  Print how much of its budget a team has left, for a script:
    fabric agent-stream teams limits 0b7e4a52-0000-4000-8000-000000000001 --output json \
      | jq '(.monthly_budget_usd | select(. != null and . > 0)) - .total_cost'"#;

/// Examples shown at the bottom of `teams set-limits --help`.
const SET_LIMITS_EXAMPLES: &str = r#"Examples:
  Give a team a $250 monthly budget, after a dry run:
    fabric agent-stream teams set-limits 0b7e4a52-0000-4000-8000-000000000001 \
      --monthly-budget-usd 250 --dry-run
    fabric agent-stream teams set-limits 0b7e4a52-0000-4000-8000-000000000001 \
      --monthly-budget-usd 250

  Cap its tokens and remove its budget:
    fabric agent-stream teams set-limits 0b7e4a52-0000-4000-8000-000000000001 \
      --monthly-token-cap 2000000 --clear budget"#;

/// Examples shown at the bottom of `teams delete --help`.
const DELETE_EXAMPLES: &str = r#"Examples:
  Delete a team after confirming:
    fabric agent-stream teams delete 0b7e4a52-0000-4000-8000-000000000001

  Delete without the prompt, for scripts:
    fabric agent-stream teams delete 0b7e4a52-0000-4000-8000-000000000001 --yes"#;

/// Examples shown at the bottom of `teams add-member --help`.
const ADD_MEMBER_EXAMPLES: &str = r#"Examples:
  Add the member with an email address:
    fabric agent-stream teams add-member 0b7e4a52-0000-4000-8000-000000000001 \
      email:ada@example.com

  Add a member by id:
    fabric agent-stream teams add-member 0b7e4a52-0000-4000-8000-000000000001 \
      6f1c2d3e-0000-4000-8000-000000000002"#;

/// Examples shown at the bottom of `teams remove-member --help`.
const REMOVE_MEMBER_EXAMPLES: &str = r#"Examples:
  Remove the member whose API key is named billing-job:
    fabric agent-stream teams remove-member 0b7e4a52-0000-4000-8000-000000000001 \
      api_key:billing-job --dry-run"#;

#[derive(Debug, Args)]
#[command(group(ArgGroup::new("source").required(true).args(["file", "name"])))]
pub struct CreateArgs {
    /// Display name of the team.
    #[arg(long, conflicts_with = "file")]
    name: Option<String>,
    /// What the team is for.
    #[arg(long, conflicts_with = "file")]
    description: Option<String>,
    /// A member of the new team: its id, or one of its identifiers written as
    /// for `members create`, such as email:ada@example.com. Repeatable.
    #[arg(long, value_name = "MEMBER", conflicts_with = "file")]
    member: Vec<String>,
    /// JSON document of the team, or - for standard input.
    #[arg(short, long)]
    file: Option<PathBuf>,
    /// Print the team that would be sent, or with --output json the preview
    /// `update --dry-run` prints, and send nothing.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, Args)]
#[command(group(ArgGroup::new("change").required(true).multiple(true).args(["file", "name", "description", "status"])))]
pub struct UpdateArgs {
    /// Id of the team (see `fabric agent-stream teams list`).
    id: String,
    /// New display name.
    #[arg(long)]
    name: Option<String>,
    /// New description.
    #[arg(long)]
    description: Option<String>,
    /// New status. A disabled team no longer counts its members' calls. Use
    /// `teams delete` to delete one.
    #[arg(long, value_enum)]
    status: Option<Status>,
    /// Complete team JSON that replaces the stored team, or - for standard
    /// input. Start from a fresh `teams get <id> --output json`.
    #[arg(short, long, conflicts_with_all = ["name", "description", "status"])]
    file: Option<PathBuf>,
    /// Show what would change, and save nothing.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, Args)]
#[command(group(ArgGroup::new("change").required(true).multiple(true)
    .args(["monthly_budget_usd", "monthly_token_cap", "clear"])))]
pub struct SetLimitsArgs {
    /// Id of the team (see `fabric agent-stream teams list`).
    id: String,
    /// New monthly budget in US dollars, such as 250 or 99.50. Must be above
    /// 0, in whole cents.
    #[arg(long, value_name = "USD", value_parser = parse_budget, allow_negative_numbers = true)]
    monthly_budget_usd: Option<f64>,
    /// New monthly token cap. Must be above 0.
    #[arg(long, value_name = "TOKENS", value_parser = parse_token_cap, allow_negative_numbers = true)]
    monthly_token_cap: Option<u64>,
    /// Remove a limit, so the team has none. Repeatable.
    #[arg(long, value_enum, value_name = "LIMIT")]
    clear: Vec<TeamLimit>,
    /// Show what would change, and save nothing.
    #[arg(long)]
    dry_run: bool,
}

/// A limit `teams set-limits --clear` removes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum TeamLimit {
    /// The monthly budget.
    Budget,
    /// The monthly token cap.
    TokenCap,
}

impl Limit for TeamLimit {
    fn field(self) -> &'static str {
        match self {
            Self::Budget => "monthly_budget_usd",
            Self::TokenCap => "monthly_token_cap",
        }
    }

    fn flag(self) -> &'static str {
        match self {
            Self::Budget => "--monthly-budget-usd",
            Self::TokenCap => "--monthly-token-cap",
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Budget => "budget",
            Self::TokenCap => "token-cap",
        }
    }
}

impl SetLimitsArgs {
    /// The changes these arguments make, refusing a flag and a --clear of
    /// the same limit.
    fn changes(&self) -> Result<LimitChanges> {
        LimitChanges::new(
            &[
                (
                    TeamLimit::Budget,
                    self.monthly_budget_usd
                        .map(|budget| json!(budget)),
                ),
                (
                    TeamLimit::TokenCap,
                    self.monthly_token_cap
                        .map(|cap| json!(cap)),
                ),
            ],
            &self.clear,
        )
    }
}

#[derive(Debug, Args)]
pub struct MemberChangeArgs {
    /// Id of the team (see `fabric agent-stream teams list`).
    team: String,
    #[arg(help = MEMBER_REF_HELP)]
    member: String,
    /// Show the change, and send nothing.
    #[arg(long)]
    dry_run: bool,
}

/// Runs one `teams` command. `connect` gives the client of the Agent Stream
/// to talk to, and is only called for a command that sends something, so
/// `create --dry-run` with no member named by identifier needs no saved
/// login. A `delete` without --yes asks at the terminal first, and is refused
/// before anything is sent when there is no terminal to ask at.
pub async fn run(
    command: TeamCommand,
    output: Output,
    connect: impl AsyncFnOnce() -> Result<GatewayClient>,
) -> Result<()> {
    if let TeamCommand::Delete { id, yes } = &command {
        refuse_without_terminal("delete", id, *yes)?;
    }
    run_with(command, output, connect, &mut AtTheTerminal).await
}

/// [`run`], with the confirmation of a `delete` answered by `prompter`.
async fn run_with(
    command: TeamCommand,
    output: Output,
    connect: impl AsyncFnOnce() -> Result<GatewayClient>,
    prompter: &mut impl Prompter,
) -> Result<()> {
    let command = match command {
        TeamCommand::Create(args)
            if args.dry_run
                && !args
                    .member
                    .iter()
                    .any(|member| is_identifier(member)) =>
        {
            return records::print_create_preview(&create_body(None, args).await?, output);
        }
        command => command,
    };
    if let TeamCommand::SetLimits(args) = &command {
        args.changes()?;
    }
    let client = connect().await?;
    match command {
        TeamCommand::List => {
            let teams = client
                .request(Method::GET, TEAMS.path, None)
                .await?;
            let shown = match output {
                Output::Table => {
                    let teams = listed(TEAMS, &teams)?;
                    let (usage, note) = usage_columns::usage_by_id(
                        &client,
                        usage_columns::usage_records(TEAMS, teams),
                        "teams",
                        "teams.view",
                    )
                    .await;
                    if let Some(note) = note {
                        eprintln!("{note}");
                    }
                    Value::Array(
                        teams
                            .iter()
                            .map(|team| list_row(team, usage.get(text_field(team, "id"))))
                            .collect(),
                    )
                }
                Output::Json => teams,
            };
            print_list(&shown, output, &tables::AGENT_STREAM_TEAMS, Scope::All)
        }
        TeamCommand::Get { id } => get(&client, &id, output).await,
        TeamCommand::Create(args) => {
            let dry_run = args.dry_run;
            let team = create_body(Some(&client), args).await?;
            if dry_run {
                return records::print_create_preview(&team, output);
            }
            let answer = client
                .request(Method::POST, TEAMS.path, Some(team))
                .await
                .map_err(|error| {
                    records::unanswered_write(error, || {
                        "Agent Stream gave no answer, so the team may have been created anyway; Agent Stream \
                         allows two teams with one name, so check `fabric agent-stream teams list` before running \
                         this again"
                            .to_owned()
                    })
                })?;
            let id = text_field(&answer, "id").to_owned();
            print_outcome(&answer, output, &stream_confirmation_line("Created", "team", &id))
        }
        TeamCommand::Update(args) => {
            let before = TEAMS
                .read(&client, &args.id)
                .await?;
            records::refuse_deleted(TEAMS, &before, &args.id)?;
            let after = updated(&before, &args)?;
            check_team(&after, Some(&before))?;
            let retry = records::Retry::for_file(args.file.is_some());
            records::save(&client, TEAMS, &args.id, &before, after, args.dry_run, retry, output).await
        }
        TeamCommand::Limits { id } => {
            limits_report(&client, &id, output)
                .await?
                .print();
            Ok(())
        }
        TeamCommand::SetLimits(args) => {
            if let Some(text) = set_limits_text(&client, &args, output).await? {
                println!("{text}");
            }
            Ok(())
        }
        TeamCommand::Delete { id, yes } => {
            let path = TEAMS.record_path(&id)?;
            let question = async {
                Ok(format!("Delete team {} and its usage metrics?", describe_target(&client, &path, &id).await?))
            };
            let aborted = format!("Aborted. Team '{}' was not deleted.", sanitize_whole(&id));
            if !ask_first(prompter, yes, "delete", &id, question, &aborted).await? {
                return Ok(());
            }
            let answer = client
                .request(Method::DELETE, &path, None)
                .await?;
            print_outcome(&answer, output, &stream_confirmation_line("Deleted", "team", &id))
        }
        TeamCommand::AddMember(args) => change_member(&client, args, Membership::Add, output).await,
        TeamCommand::RemoveMember(args) => change_member(&client, args, Membership::Remove, output).await,
    }
}

/// `teams get`: the team document, then in table output a table of its
/// members.
async fn get(
    client: &GatewayClient,
    id: &str,
    output: Output,
) -> Result<()> {
    let report = get_report(client, id, output).await?;
    if let Some(warning) = &report.warning {
        eprintln!("{warning}");
    }
    println!("{}", report.stdout);
    Ok(())
}

/// What `teams get` prints: the text for standard output and, when the
/// members can't be read, the warning for standard error.
#[derive(Debug)]
struct GetReport {
    stdout: String,
    warning: Option<String>,
}

/// [`get`] without the printing.
async fn get_report(
    client: &GatewayClient,
    id: &str,
    output: Output,
) -> Result<GetReport> {
    let team = TEAMS.read(client, id).await?;
    let document = pretty_json_for_terminal(&team)?;
    if let Output::Json = output {
        return Ok(GetReport {
            stdout: document,
            warning: None,
        });
    }
    let ids = member_ids(&team);
    let (members, warning) = match client
        .request(Method::GET, MEMBERS.path, None)
        .await
        .and_then(|answer| listed(MEMBERS, &answer).map(<[Value]>::to_vec))
    {
        Ok(members) => (Some(members), None),
        // The team was read, so show it with the ids it holds rather than
        // fail: reading members needs its own permission.
        Err(error) => {
            (None, Some(format!("warning: could not read the members, so only their ids are shown: {error:#}")))
        }
    };
    let table =
        tables::render_scoped(&tables::AGENT_STREAM_TEAM_MEMBERS, &member_rows(&ids, members.as_deref()), Scope::All);
    Ok(GetReport {
        stdout: format!("{document}\n\nMembers:\n{}", table.join("\n")),
        warning,
    })
}

/// The rows of the members table of `teams get`: each id of the team with the
/// member `members list` gave for it, or "(not listed)" when the list has
/// none. With no list (`None`, it could not be read), each row is the id
/// alone.
fn member_rows(
    ids: &[String],
    members: Option<&[Value]>,
) -> Vec<Value> {
    ids.iter()
        .map(|member_id| match members {
            None => json!({ "id": member_id }),
            Some(members) => members
                .iter()
                .find(|member| text_field(member, "id") == member_id)
                .map_or_else(|| json!({ "id": member_id, "status": "(not listed)" }), members::list_row),
        })
        .collect()
}

/// `teams limits` without the printing. Reads the team, to refuse a deleted
/// one and to count its members, then its usage. Notes say when the team is
/// disabled, and when Agent Stream left out members this login can't see.
async fn limits_report(
    client: &GatewayClient,
    id: &str,
    output: Output,
) -> Result<LimitsReport> {
    let team = TEAMS.read(client, id).await?;
    let status = text_field(&team, "status");
    if status == "deleted" {
        bail!("team '{id}' is deleted, so Agent Stream no longer applies its limits");
    }
    let usage = client
        .request(Method::GET, &format!("{}/usage", TEAMS.record_path(id)?), None)
        .await?;
    if !usage.is_object() {
        bail!("Agent Stream did not answer with the usage of team '{id}'");
    }
    let Some(listed_members) = usage
        .get("members")
        .and_then(Value::as_array)
    else {
        bail!("Agent Stream did not answer with the usage of each member of team '{id}'");
    };
    let mut notes = Vec::new();
    if status == "disabled" {
        notes.push(format!("note: team '{id}' is disabled, so Agent Stream does not check its limits"));
    }
    let total = member_ids(&team).len();
    if listed_members.len() < total {
        notes.push(format!(
            "note: this login can't see {} of the team's {total} members, so the table leaves them out and this \
             login can't save the team's limits; the team's totals still count them",
            total - listed_members.len()
        ));
    }
    let stdout = match output {
        Output::Json => pretty_json_for_terminal(&usage)?,
        Output::Table => limits_lines(&usage, listed_members).join("\n"),
    };
    Ok(LimitsReport { stdout, notes })
}

/// The tables of `teams limits`: the team's spend and tokens against its
/// limits, then each listed member's spend and tokens.
fn limits_lines(
    usage: &Value,
    members: &[Value],
) -> Vec<String> {
    let mut lines = format_rows(
        &["THIS MONTH", "USED", "LIMIT"],
        &[
            vec![
                "spend".to_owned(),
                tables::dollars(usage.get("total_cost")),
                team_limit_cell(usage.get("monthly_budget_usd"), |budget| tables::dollars(Some(budget))),
            ],
            vec![
                "tokens".to_owned(),
                count(usage.get("total_tokens")),
                team_limit_cell(usage.get("monthly_token_cap"), |cap| records::limit_cell(Some(cap))),
            ],
        ],
    );
    lines.push(String::new());
    lines.push("Members:".to_owned());
    if members.is_empty() {
        lines.push("No members listed.".to_owned());
        return lines;
    }
    let rows: Vec<Vec<String>> = members
        .iter()
        .map(|member| {
            vec![
                tables::whole_cell(text_field(member, "member_id")),
                tables::table_cell(text_field(member, "label")),
                tables::dollars(member.get("total_cost")),
                count(member.get("total_tokens")),
            ]
        })
        .collect();
    lines.extend(format_rows(&["ID", "NAME", "SPENT", "TOKENS"], &rows));
    lines
}

/// A team budget or token cap: "none" when unset, and "none (stored as 0)"
/// for a stored 0, since Agent Stream reads 0 as no limit for these two.
fn team_limit_cell(
    value: Option<&Value>,
    show: impl Fn(&Value) -> String,
) -> String {
    match present(value) {
        None => "none".to_owned(),
        Some(limit) if limit.as_f64() == Some(0.0) => "none (stored as 0)".to_owned(),
        Some(limit) => show(limit),
    }
}

/// A whole number, or `-` when it is not one.
fn count(value: Option<&Value>) -> String {
    value
        .and_then(Value::as_u64)
        .map_or_else(|| "-".to_owned(), |number| number.to_string())
}

/// `teams set-limits` without the printing, through [`records::save_limits`],
/// with advice added when Agent Stream refuses the save over a member.
async fn set_limits_text(
    client: &GatewayClient,
    args: &SetLimitsArgs,
    output: Output,
) -> Result<Option<String>> {
    records::save_limits(TEAMS, client, &args.id, &args.changes()?, args.dry_run, output, |error, before| {
        explain_member_refusal(error, before, &args.id)
    })
    .await
}

/// Agent Stream's refusal of a team save that names a member that is
/// deleted, missing, in another tenant, or hidden from the login.
const MEMBER_NOT_ACCESSIBLE: &str = "Member reference is not accessible";

/// A failed save of the team `team`, with advice added when Agent Stream
/// refused it with [`MEMBER_NOT_ACCESSIBLE`]: Agent Stream checks every
/// member of the team on each save, so each must still exist, must not
/// belong to another tenant, and must be visible to the login. Any other
/// error is returned as it is.
fn explain_member_refusal(
    error: anyhow::Error,
    team: &Value,
    id: &str,
) -> anyhow::Error {
    let refused = response_status(&error) == Some(StatusCode::BAD_REQUEST)
        && !member_ids(team).is_empty()
        && error
            .to_string()
            .contains(MEMBER_NOT_ACCESSIBLE);
    if !refused {
        return error;
    }
    status_error(
        StatusCode::BAD_REQUEST,
        format!(
            "{error}; Agent Stream checks every member of the team on each save, so every member must still exist, \
             must not belong to a tenant other than the team's, and must be visible to this login. `fabric \
             agent-stream teams limits {id}` says how many this login can't see"
        ),
    )
}

/// The largest --monthly-budget-usd: one trillion US dollars, well below
/// the size where an `f64` stops holding every whole cent exactly.
const MAX_BUDGET_USD: f64 = 1_000_000_000_000.0;

/// The value of --monthly-budget-usd: a number of US dollars above 0 and
/// at most [`MAX_BUDGET_USD`], written with at most two decimals and no
/// exponent, so the budget shown is the budget stored. The decimals are
/// counted on the text typed, not on the parsed number.
fn parse_budget(text: &str) -> std::result::Result<f64, String> {
    const NOT_DOLLARS: &str = "must be a number of US dollars, such as 250 or 99.50";
    let text = text.trim();
    let budget: f64 = text
        .parse()
        .map_err(|_| NOT_DOLLARS.to_owned())?;
    if !budget.is_finite() || text.contains(['e', 'E']) {
        return Err(NOT_DOLLARS.to_owned());
    }
    if budget < 0.0 {
        return Err(
            "a budget can't be negative; give at least 0.01, or use `--clear budget` to remove the budget".to_owned()
        );
    }
    if budget <= 0.0 {
        return Err("0 is refused: Agent Stream reads a budget of 0 as no budget; use `--clear budget` to remove \
                    the budget"
            .to_owned());
    }
    if text
        .split_once('.')
        .is_some_and(|(_, decimals)| decimals.len() > 2)
    {
        return Err("a budget is in whole cents, so give at most two decimals, such as 99.50".to_owned());
    }
    if budget > MAX_BUDGET_USD {
        return Err(
            "a budget can't be more than 1000000000000 US dollars; use `--clear budget` for no budget".to_owned()
        );
    }
    Ok(budget)
}

/// The value of --monthly-token-cap: a whole number above 0.
fn parse_token_cap(text: &str) -> std::result::Result<u64, String> {
    records::parse_count(
        text,
        u64::MAX,
        "Agent Stream reads a token cap of 0 as no cap; use `--clear token-cap` to remove the cap",
    )
}

/// The team `teams create` sends: the --file document, or one built from the
/// flags with each member named by identifier looked up through `client`,
/// with an empty `id` for Agent Stream to replace, checked as Agent Stream
/// would check it. A team built from flags is also checked with its members
/// as given before any of them is looked up, so a blank name or a member
/// given twice stops the command before the token is sent.
async fn create_body(
    client: Option<&GatewayClient>,
    args: CreateArgs,
) -> Result<Value> {
    let team = match args.file {
        Some(file) => read_json(&file)?,
        None => {
            let name = args.name.unwrap_or_default();
            let mut team = json!({ "name": name, "members": args.member });
            if let Some(description) = args.description {
                team["description"] = Value::String(description);
            }
            // The team is checked with the members as given first, so one
            // Agent Stream would refuse stops before a lookup sends the token.
            check_team(&team, None)?;
            let mut members = Vec::new();
            for reference in &args.member {
                members.push(Value::String(resolve_member(client, reference).await?));
            }
            team["members"] = Value::Array(members);
            team
        }
    };
    let team = records::with_empty_id(TEAMS, team)?;
    records::refuse_kept_on_create(TEAMS, &team)?;
    check_team(&team, None)?;
    Ok(team)
}

/// The team `teams update` would save: `before` with the flags applied, or
/// the --file document with the fields Agent Stream keeps put back.
fn updated(
    before: &Value,
    args: &UpdateArgs,
) -> Result<Value> {
    if let Some(file) = &args.file {
        return records::replacement(TEAMS, read_json(file)?, before, &args.id);
    }
    let mut after = before.clone();
    if let Some(name) = &args.name {
        after["name"] = Value::String(name.clone());
    }
    if let Some(description) = &args.description {
        after["description"] = Value::String(description.clone());
    }
    if let Some(status) = args.status {
        after["status"] = Value::String(status.as_str().to_owned());
    }
    Ok(after)
}

/// Whether `teams add-member` or `teams remove-member` is running.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Membership {
    Add,
    Remove,
}

/// `teams add-member` and `teams remove-member`: reads the team, finds the
/// member, and asks Agent Stream to add or remove it unless the team already
/// is as asked or this is a dry run.
async fn change_member(
    client: &GatewayClient,
    args: MemberChangeArgs,
    membership: Membership,
    output: Output,
) -> Result<()> {
    let team = TEAMS
        .read(client, &args.team)
        .await?;
    records::refuse_deleted(TEAMS, &team, &args.team)?;
    let member_id = resolve_member(Some(client), &args.member).await?;
    let ids = member_ids(&team);
    let present_now = ids.contains(&member_id);
    if present_now == (membership == Membership::Add) {
        let state = if present_now {
            "already in"
        } else {
            "not in"
        };
        eprintln!(
            "Member '{}' is {state} team '{}', so nothing was sent.",
            sanitize_for_terminal(&member_id),
            args.team
        );
        if let Output::Json = output {
            println!("{}", pretty_json_for_terminal(&team)?);
        }
        return Ok(());
    }
    let mut after = team.clone();
    let mut new_ids: Vec<Value> = ids
        .iter()
        .filter(|id| **id != member_id)
        .map(|id| Value::String(id.clone()))
        .collect();
    if membership == Membership::Add {
        new_ids.push(Value::String(member_id.clone()));
    }
    after["members"] = Value::Array(new_ids);
    let change = records::Changes::of_fields(&[Change {
        path: "members".to_owned(),
        before: team.get("members").cloned(),
        after: after.get("members").cloned(),
    }]);
    if args.dry_run {
        println!("{}", records::preview(&change, &after, output)?);
        return Ok(());
    }
    let team_path = TEAMS.record_path(&args.team)?;
    let (answer, verb, preposition) = match membership {
        Membership::Add => (
            client
                .request(Method::POST, &format!("{team_path}/members"), Some(json!({ "member_id": member_id })))
                .await?,
            "Added",
            "to",
        ),
        Membership::Remove => (
            client
                .request(Method::DELETE, &entity_path(&format!("{team_path}/members"), &member_id), None)
                .await?,
            "Removed",
            "from",
        ),
    };
    let confirmation = format!(
        "{}, {preposition} team, id: '{}'",
        stream_confirmation_line(verb, "member", &member_id),
        sanitize_for_terminal(&args.team)
    );
    match output {
        Output::Table => {
            println!("{}\n{confirmation}", records::change_summary(&change));
            Ok(())
        }
        Output::Json => print_outcome(&answer, output, &confirmation),
    }
}

/// The id of the member `reference` names: an identifier is looked up in
/// `members list` through `client` and must match exactly one member; any
/// other text is taken as an id.
async fn resolve_member(
    client: Option<&GatewayClient>,
    reference: &str,
) -> Result<String> {
    if !is_identifier(reference) {
        MEMBERS.record_path(reference)?;
        return Ok(reference.to_owned());
    }
    let wanted = parse_identifier(reference)?;
    let client = client.context("a member named by identifier needs a saved login to look it up")?;
    let answer = client
        .request(Method::GET, MEMBERS.path, None)
        .await
        .context("look up the member by identifier")?;
    let matches: Vec<&str> = listed(MEMBERS, &answer)?
        .iter()
        .filter(|member| {
            identifiers_of(member)
                .iter()
                .any(|identifier| same_identifier(identifier, &wanted))
        })
        .map(|member| text_field(member, "id"))
        .collect();
    match matches.as_slice() {
        [id] if !id.is_empty() => Ok((*id).to_owned()),
        [_] => {
            bail!("Agent Stream listed the member with identifier {} without an id", sanitize_for_terminal(reference))
        }
        [] => bail!(
            "no member has identifier {}; see `fabric agent-stream members list`",
            sanitize_for_terminal(reference)
        ),
        _ => bail!("more than one member has identifier {}; name the member by id", sanitize_for_terminal(reference)),
    }
}

/// The member ids of `team`.
fn member_ids(team: &Value) -> Vec<String> {
    team.get("members")
        .and_then(Value::as_array)
        .map(|members| {
            members
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Refuses a team Agent Stream would refuse, or would save without a field it
/// does not know. A field name the `stored` team already has counts as known.
fn check_team(
    team: &Value,
    stored: Option<&Value>,
) -> Result<()> {
    let Some(fields) = team.as_object() else {
        bail!("a team must be a JSON object");
    };
    check_fields(fields, &known_names(&TEAM_FIELDS, stored.into_iter()), "the team")?;
    if text_field(team, "name")
        .trim()
        .is_empty()
    {
        bail!("the team needs a `name` that is not blank");
    }
    records::check_status(TEAMS, fields)?;
    match present(fields.get("members")) {
        None => {}
        Some(Value::Array(members)) => {
            let mut seen = std::collections::BTreeSet::new();
            for member in members {
                let id = member
                    .as_str()
                    .filter(|id| !id.trim().is_empty())
                    .context("each of the team's `members` must be a member id that is not blank")?;
                if !seen.insert(id) {
                    bail!("the team has member '{}' twice", sanitize_for_terminal(id));
                }
            }
        }
        Some(_) => bail!("the team's `members` must be a list of member ids"),
    }
    Ok(())
}

/// The row of `teams list` in table output for `team`: its own fields, with
/// the number of its members in place of their ids, and this month's spend
/// and tokens from `usage` against the team's limits.
fn list_row(
    team: &Value,
    usage: Option<&Value>,
) -> Value {
    let mut row = Map::new();
    for field in ["id", "name", "status", "updated_at"] {
        if let Some(value) = team.get(field) {
            row.insert(field.to_owned(), value.clone());
        }
    }
    row.insert("member_count".to_owned(), json!(member_ids(team).len()));
    usage_columns::add_usage_cells(&mut row, usage);
    Value::Object(row)
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::{
        super::test_support::{
            Route, ScriptedPrompter, TEST_ACCESS_TOKEN, UnusedKeyring, json_file, request_body, run_stream,
            saved_login, scripted_agent_stream, sends_bearer, start_lines, stream_args, test_client,
        },
        *,
    };
    use clap::Parser;

    use crate::config::Config;

    const TEAM_ID: &str = "0b7e4a52-0000-4000-8000-000000000001";

    #[test]
    fn the_limits_set_limits_changes_are_the_ones_update_file_points_to_it_for() {
        let fields: Vec<&str> = <TeamLimit as clap::ValueEnum>::value_variants()
            .iter()
            .map(|limit| limit.field())
            .collect();
        assert_eq!(TEAMS.limits, fields);
    }

    const STORED: &str = r#"{"id":"0b7e4a52-0000-4000-8000-000000000001","name":"Research","status":"enabled",
        "system":false,"members":["m-ada"],"monthly_budget_usd":100.0,"monthly_token_cap":5000,
        "created_at":"2026-11-01T00:00:00Z","updated_at":"2026-11-02T00:00:00Z"}"#;
    const STORED_LATER: &str = r#"{"id":"0b7e4a52-0000-4000-8000-000000000001","name":"Research","status":"enabled",
        "system":false,"members":["m-ada"],"monthly_budget_usd":100.0,"monthly_token_cap":5000,
        "created_at":"2026-11-01T00:00:00Z","updated_at":"2026-11-03T00:00:00Z"}"#;
    const MEMBER_LIST: &str = r#"[
        {"id":"m-ada","name":"Ada","status":"enabled","identifiers":[{"kind":"email","email":"ada@example.com"}]},
        {"id":"m-bob","name":"Bob","status":"enabled","identifiers":[{"kind":"api_key","key_name":"bob-key"}]}]"#;

    const GET_STORED: Route = ("GET /api/v1/teams/0b7e4a52-0000-4000-8000-000000000001", "HTTP/1.1 200 OK", STORED);
    const PUT_OK: Route = ("PUT /api/v1/teams/0b7e4a52-0000-4000-8000-000000000001", "HTTP/1.1 200 OK", STORED);
    const MEMBERS_OK: Route = ("GET /api/v1/members", "HTTP/1.1 200 OK", MEMBER_LIST);

    async fn run_teams(
        words: &[&str],
        routes: Vec<Route>,
    ) -> (Result<()>, Arc<Mutex<Vec<String>>>) {
        let (host, requests) = scripted_agent_stream(routes).await;
        let (saved, credentials) = saved_login(&host, TEST_ACCESS_TOKEN);
        let result = run_stream(words, saved, &credentials).await;
        (result, requests)
    }

    fn body_of(
        requests: &Arc<Mutex<Vec<String>>>,
        index: usize,
    ) -> Value {
        let recorded = requests.lock().unwrap();
        serde_json::from_str(request_body(&recorded[index])).unwrap_or_else(|error| panic!("{error}"))
    }

    fn error_text(result: Result<()>) -> String {
        match result {
            Err(error) => format!("{error:#}"),
            Ok(()) => panic!("expected the command to fail"),
        }
    }

    #[test]
    fn member_rows_mark_an_unlisted_member_only_when_the_list_was_read() {
        let ids = vec!["m-ada".to_owned(), "m-gone".to_owned()];
        let listed: Vec<Value> = serde_json::from_str(MEMBER_LIST).unwrap();
        let rows = member_rows(&ids, Some(&listed));
        assert_eq!(rows[0]["identifier_list"], json!("email:ada@example.com"));
        assert_eq!(rows[1], json!({"id":"m-gone","status":"(not listed)"}));
        assert_eq!(member_rows(&ids, None), [json!({"id":"m-ada"}), json!({"id":"m-gone"})]);
    }

    #[test]
    fn list_row_counts_members_instead_of_listing_ids() {
        let stored: Value = serde_json::from_str(STORED).unwrap();
        assert_eq!(
            list_row(&stored, None),
            json!({"id":TEAM_ID,"name":"Research","status":"enabled","updated_at":"2026-11-02T00:00:00Z",
                   "member_count":1,"budget":"-","tokens":"-"})
        );
    }

    #[tokio::test]
    async fn create_resolves_members_named_by_identifier_and_sends_an_empty_id() {
        let (result, requests) = run_teams(
            &["teams", "create", "--name", "Research", "--member", "email:ADA@example.com", "--member", "m-carol"],
            vec![MEMBERS_OK, ("POST /api/v1/teams", "HTTP/1.1 200 OK", STORED)],
        )
        .await;
        result.unwrap();
        assert_eq!(start_lines(&requests), ["GET /api/v1/members HTTP/1.1", "POST /api/v1/teams HTTP/1.1"]);
        assert_eq!(body_of(&requests, 1), json!({"id":"","name":"Research","members":["m-ada","m-carol"]}));
    }

    #[tokio::test]
    async fn create_stops_when_an_identifier_matches_no_member_and_refuses_a_bad_team() {
        let (result, requests) = run_teams(
            &["teams", "create", "--name", "Research", "--member", "email:nobody@example.com"],
            vec![MEMBERS_OK],
        )
        .await;
        assert!(error_text(result).contains("no member has identifier"));
        assert_eq!(start_lines(&requests), ["GET /api/v1/members HTTP/1.1"]);

        for (document, expected) in [
            (r#"{"name":" "}"#, "`name` that is not blank"),
            (r#"{"name":"R","members":["m-ada","m-ada"]}"#, "twice"),
            (r#"{"name":"R","monthly_budget_usd":10}"#, "can't be set when a team is created"),
            (r#"{"name":"R","membres":[]}"#, "'membres'"),
        ] {
            let file = json_file(document);
            let (result, requests) =
                run_teams(&["teams", "create", "--file", file.path().to_str().unwrap()], vec![]).await;
            assert!(error_text(result).contains(expected), "{document}");
            assert!(start_lines(&requests).is_empty(), "{document}");
        }
    }

    #[tokio::test]
    async fn create_checks_the_team_from_flags_before_a_member_lookup_sends_the_token() {
        for (words, expected) in [
            (
                ["teams", "create", "--name", " ", "--member", "email:ada@example.com"].as_slice(),
                "`name` that is not blank",
            ),
            (
                [
                    "teams",
                    "create",
                    "--name",
                    "R",
                    "--member",
                    "email:ada@example.com",
                    "--member",
                    "email:ada@example.com",
                ]
                .as_slice(),
                "twice",
            ),
        ] {
            let (result, requests) = run_teams(words, vec![MEMBERS_OK]).await;
            assert!(error_text(result).contains(expected), "{words:?}");
            assert!(start_lines(&requests).is_empty(), "{words:?}");
        }
    }

    #[tokio::test]
    async fn create_dry_run_with_member_ids_only_needs_no_login() {
        let dir = tempfile::tempdir().unwrap();
        super::super::dispatch_with(
            stream_args(&["teams", "create", "--name", "Research", "--member", "m-ada", "--dry-run"]),
            Config::default(),
            &UnusedKeyring,
            &dir.path()
                .join("agent-stream.toml"),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn more_than_one_member_with_the_identifier_is_refused() {
        let twice = r#"[{"id":"m-1","identifiers":[{"kind":"custom","value":"x"}]},
                        {"id":"m-2","identifiers":[{"kind":"custom","value":"X "}]}]"#;
        let (result, requests) = run_teams(
            &["teams", "add-member", TEAM_ID, "custom:x"],
            vec![GET_STORED, ("GET /api/v1/members", "HTTP/1.1 200 OK", twice)],
        )
        .await;
        assert!(error_text(result).contains("more than one member"));
        assert!(
            !start_lines(&requests)
                .iter()
                .any(|line| line.starts_with("POST"))
        );
    }

    #[tokio::test]
    async fn add_member_posts_the_resolved_id_and_skips_a_member_already_in_the_team() {
        let (result, requests) = run_teams(
            &["teams", "add-member", TEAM_ID, "api_key:bob-key"],
            vec![
                GET_STORED,
                MEMBERS_OK,
                ("POST /api/v1/teams/0b7e4a52-0000-4000-8000-000000000001/members", "HTTP/1.1 200 OK", STORED),
            ],
        )
        .await;
        result.unwrap();
        assert_eq!(
            start_lines(&requests)[2],
            "POST /api/v1/teams/0b7e4a52-0000-4000-8000-000000000001/members HTTP/1.1"
        );
        assert_eq!(body_of(&requests, 2), json!({"member_id":"m-bob"}));

        let (result, requests) = run_teams(&["teams", "add-member", TEAM_ID, "m-ada"], vec![GET_STORED]).await;
        result.unwrap();
        assert_eq!(start_lines(&requests).len(), 1);
    }

    #[tokio::test]
    async fn remove_member_deletes_by_id_and_a_dry_run_sends_nothing() {
        let (result, requests) = run_teams(
            &["teams", "remove-member", TEAM_ID, "m-ada"],
            vec![
                GET_STORED,
                ("DELETE /api/v1/teams/0b7e4a52-0000-4000-8000-000000000001/members/m-ada", "HTTP/1.1 200 OK", STORED),
            ],
        )
        .await;
        result.unwrap();
        assert_eq!(
            start_lines(&requests)[1],
            "DELETE /api/v1/teams/0b7e4a52-0000-4000-8000-000000000001/members/m-ada HTTP/1.1"
        );

        let (result, requests) =
            run_teams(&["teams", "remove-member", TEAM_ID, "m-ada", "--dry-run"], vec![GET_STORED]).await;
        result.unwrap();
        assert_eq!(start_lines(&requests).len(), 1);
    }

    #[tokio::test]
    async fn remove_member_by_identifier_and_an_unknown_kind_is_refused() {
        let (result, requests) = run_teams(
            &["teams", "remove-member", TEAM_ID, "email:ada@example.com"],
            vec![
                GET_STORED,
                MEMBERS_OK,
                ("DELETE /api/v1/teams/0b7e4a52-0000-4000-8000-000000000001/members/m-ada", "HTTP/1.1 200 OK", STORED),
            ],
        )
        .await;
        result.unwrap();
        assert_eq!(
            start_lines(&requests)[2],
            "DELETE /api/v1/teams/0b7e4a52-0000-4000-8000-000000000001/members/m-ada HTTP/1.1"
        );

        let (result, requests) =
            run_teams(&["teams", "add-member", TEAM_ID, "emial:ada@example.com"], vec![GET_STORED]).await;
        assert!(error_text(result).contains("must be email, subject, api_key, or custom"));
        assert_eq!(start_lines(&requests).len(), 1);
    }

    #[tokio::test]
    async fn a_team_update_file_can_t_change_its_budget_and_a_stale_one_is_refused() {
        let mut changed: Value = serde_json::from_str(STORED).unwrap();
        changed["monthly_token_cap"] = json!(1);
        let file = json_file(&changed.to_string());
        let (result, requests) =
            run_teams(&["teams", "update", TEAM_ID, "--file", file.path().to_str().unwrap()], vec![GET_STORED, PUT_OK])
                .await;
        assert!(error_text(result).contains("can't change the team's `monthly_token_cap`"));
        assert_eq!(start_lines(&requests).len(), 1);

        let stale = json_file(STORED_LATER);
        let (result, requests) = run_teams(
            &["teams", "update", TEAM_ID, "--file", stale.path().to_str().unwrap()],
            vec![GET_STORED, PUT_OK],
        )
        .await;
        assert!(error_text(result).contains("updated_at does not match"));
        assert_eq!(start_lines(&requests).len(), 1);
    }

    #[tokio::test]
    async fn an_update_file_overtaken_by_another_save_says_to_get_a_fresh_json_copy() {
        let mut document: Value = serde_json::from_str(STORED).unwrap();
        document["name"] = json!("Applied");
        let file = json_file(&document.to_string());
        let (result, requests) = run_teams(
            &["teams", "update", TEAM_ID, "--file", file.path().to_str().unwrap()],
            vec![
                GET_STORED,
                ("GET /api/v1/teams/0b7e4a52-0000-4000-8000-000000000001", "HTTP/1.1 200 OK", STORED_LATER),
                PUT_OK,
            ],
        )
        .await;
        let text = error_text(result);
        assert!(
            text.contains(&format!(
                "get a fresh copy with `fabric agent-stream teams get {TEAM_ID} --output json`, apply the change to \
                 it, and update again"
            )),
            "{text}"
        );
        assert!(
            !start_lines(&requests)
                .iter()
                .any(|line| line.starts_with("PUT ")),
            "{:?}",
            start_lines(&requests)
        );
    }

    #[tokio::test]
    async fn update_keeps_members_and_caps_and_stops_on_a_later_save() {
        let (result, requests) =
            run_teams(&["teams", "update", TEAM_ID, "--name", "Applied"], vec![GET_STORED, PUT_OK]).await;
        result.unwrap();
        let sent = body_of(&requests, 2);
        assert_eq!(sent["name"], json!("Applied"));
        assert_eq!(sent["members"], json!(["m-ada"]));
        assert_eq!(sent["monthly_token_cap"], json!(5000));

        let (result, requests) = run_teams(
            &["teams", "update", TEAM_ID, "--status", "disabled"],
            vec![
                GET_STORED,
                ("GET /api/v1/teams/0b7e4a52-0000-4000-8000-000000000001", "HTTP/1.1 200 OK", STORED_LATER),
                PUT_OK,
            ],
        )
        .await;
        assert!(error_text(result).contains("saved by someone else"));
        assert!(
            !start_lines(&requests)
                .iter()
                .any(|line| line.starts_with("PUT"))
        );
    }

    #[tokio::test]
    async fn get_reads_the_team_then_the_members_and_still_succeeds_when_members_are_refused() {
        let (result, requests) = run_teams(&["teams", "get", TEAM_ID], vec![GET_STORED, MEMBERS_OK]).await;
        result.unwrap();
        assert_eq!(
            start_lines(&requests),
            ["GET /api/v1/teams/0b7e4a52-0000-4000-8000-000000000001 HTTP/1.1", "GET /api/v1/members HTTP/1.1"]
        );

        let (result, _) = run_teams(
            &["teams", "get", TEAM_ID],
            vec![GET_STORED, ("GET /api/v1/members", "HTTP/1.1 403 Forbidden", "")],
        )
        .await;
        result.unwrap();
    }

    #[tokio::test]
    async fn delete_shows_the_built_in_team_refusal() {
        let (result, _) = run_teams(
            &["teams", "delete", "anonymous", "--yes"],
            vec![(
                "DELETE /api/v1/teams/anonymous",
                "HTTP/1.1 400 Bad Request",
                "This is a built-in system team and cannot be deleted. Disable it instead.",
            )],
        )
        .await;
        assert!(error_text(result).contains("Disable it instead"));
    }

    #[tokio::test]
    async fn update_file_replaces_the_team_and_a_dry_run_sends_nothing() {
        let mut document: Value = serde_json::from_str(STORED).unwrap();
        document["description"] = json!("Applied research");
        let file = json_file(&document.to_string());
        let (result, requests) =
            run_teams(&["teams", "update", TEAM_ID, "--file", file.path().to_str().unwrap()], vec![GET_STORED, PUT_OK])
                .await;
        result.unwrap();
        let sent = body_of(&requests, 2);
        assert_eq!(sent["description"], json!("Applied research"));
        assert_eq!(sent["members"], json!(["m-ada"]));

        let (result, requests) =
            run_teams(&["teams", "update", TEAM_ID, "--name", "Applied", "--dry-run"], vec![GET_STORED, PUT_OK]).await;
        result.unwrap();
        assert_eq!(start_lines(&requests), ["GET /api/v1/teams/0b7e4a52-0000-4000-8000-000000000001 HTTP/1.1"]);
    }

    #[tokio::test]
    async fn add_member_with_json_output_and_a_successful_delete() {
        let (result, requests) = run_teams(
            &["-o", "json", "teams", "add-member", TEAM_ID, "m-bob"],
            vec![
                GET_STORED,
                ("POST /api/v1/teams/0b7e4a52-0000-4000-8000-000000000001/members", "HTTP/1.1 200 OK", STORED),
            ],
        )
        .await;
        result.unwrap();
        assert_eq!(
            start_lines(&requests),
            [
                "GET /api/v1/teams/0b7e4a52-0000-4000-8000-000000000001 HTTP/1.1",
                "POST /api/v1/teams/0b7e4a52-0000-4000-8000-000000000001/members HTTP/1.1"
            ]
        );

        let (result, requests) = run_teams(
            &["teams", "delete", TEAM_ID, "--yes"],
            vec![("DELETE /api/v1/teams/0b7e4a52-0000-4000-8000-000000000001", "HTTP/1.1 204 No Content", "")],
        )
        .await;
        result.unwrap();
        assert_eq!(start_lines(&requests), ["DELETE /api/v1/teams/0b7e4a52-0000-4000-8000-000000000001 HTTP/1.1"]);
    }

    #[tokio::test]
    async fn get_prints_the_team_then_a_table_of_its_members_with_their_identifiers() {
        let (host, _) = scripted_agent_stream(vec![GET_STORED, MEMBERS_OK]).await;
        let client = GatewayClient::for_agent_stream(host, TEST_ACCESS_TOKEN).unwrap();
        let report = get_report(&client, TEAM_ID, Output::Table)
            .await
            .unwrap();
        assert_eq!(report.warning, None);
        assert!(
            report
                .stdout
                .contains("\"name\": \"Research\""),
            "{}",
            report.stdout
        );
        let table = report
            .stdout
            .split("\n\nMembers:\n")
            .nth(1)
            .unwrap_or_else(|| panic!("no members table:\n{}", report.stdout));
        assert!(table.starts_with("ID") && table.contains("IDENTIFIERS"), "{table}");
        let row = table
            .lines()
            .find(|line| line.starts_with("m-ada"))
            .unwrap_or_else(|| panic!("no m-ada row:\n{table}"));
        assert!(row.contains("Ada") && row.contains("email:ada@example.com") && row.contains("enabled"), "{row}");
        assert!(!table.contains("m-bob"), "a member of no team is shown:\n{table}");
    }

    #[tokio::test]
    async fn get_warns_and_shows_only_member_ids_when_the_member_list_is_refused() {
        let (host, _) = scripted_agent_stream(vec![
            GET_STORED,
            ("GET /api/v1/members", "HTTP/1.1 403 Forbidden", "Insufficient permissions"),
        ])
        .await;
        let client = GatewayClient::for_agent_stream(host, TEST_ACCESS_TOKEN).unwrap();
        let report = get_report(&client, TEAM_ID, Output::Table)
            .await
            .unwrap();
        let warning = report
            .warning
            .expect("a warning on standard error");
        assert!(warning.starts_with("warning: could not read the members, so only their ids are shown: "), "{warning}");
        assert!(warning.contains("Insufficient permissions"), "{warning}");
        assert!(!warning.contains(TEST_ACCESS_TOKEN), "{warning}");
        let table = report
            .stdout
            .split("\n\nMembers:\n")
            .nth(1)
            .unwrap();
        let row = table
            .lines()
            .find(|line| line.starts_with("m-ada"))
            .unwrap_or_else(|| panic!("{table}"));
        assert!(!row.contains("(not listed)") && !row.contains("email:"), "{row}");
    }

    #[tokio::test]
    async fn get_with_json_output_prints_the_team_only_and_reads_no_members() {
        let (host, requests) = scripted_agent_stream(vec![GET_STORED, MEMBERS_OK]).await;
        let client = GatewayClient::for_agent_stream(host, TEST_ACCESS_TOKEN).unwrap();
        let report = get_report(&client, TEAM_ID, Output::Json)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&report.stdout).unwrap(),
            serde_json::from_str::<Value>(STORED).unwrap()
        );
        assert_eq!(start_lines(&requests), ["GET /api/v1/teams/0b7e4a52-0000-4000-8000-000000000001 HTTP/1.1"]);
    }

    const DELETED_TEAM: &str =
        r#"{"id":"t-gone","name":"Gone","status":"deleted","members":["m-ada"],"updated_at":"2026-11-02T00:00:00Z"}"#;

    #[tokio::test]
    async fn add_member_and_remove_member_refuse_a_deleted_team_after_reading_it() {
        for words in [&["teams", "add-member", "t-gone", "m-bob"][..], &["teams", "remove-member", "t-gone", "m-ada"]] {
            let (result, requests) =
                run_teams(words, vec![("GET /api/v1/teams/t-gone", "HTTP/1.1 200 OK", DELETED_TEAM)]).await;
            assert!(error_text(result).contains("team 't-gone' is deleted, so it can't be changed"), "{words:?}");
            assert_eq!(start_lines(&requests), ["GET /api/v1/teams/t-gone HTTP/1.1"], "{words:?}");
        }
    }

    /// The usage of [`STORED`] this month, as `GET /v1/teams/{id}/usage`
    /// answers it.
    const USAGE: &str = r#"{"team_id":"0b7e4a52-0000-4000-8000-000000000001","name":"Research","total_cost":12.5,
        "total_tokens":1200,"monthly_budget_usd":100.0,"monthly_token_cap":5000,"members":[{"member_id":"m-ada",
        "label":"Ada","total_cost":12.5,"total_tokens":1200,"period_start":"2026-11-01T00:00:00Z",
        "period_end":"2026-12-01T00:00:00Z"}]}"#;

    const GET_USAGE: Route = ("GET /api/v1/teams/0b7e4a52-0000-4000-8000-000000000001/usage", "HTTP/1.1 200 OK", USAGE);
    const TEAM_LINE: &str = "GET /api/v1/teams/0b7e4a52-0000-4000-8000-000000000001 HTTP/1.1";
    const USAGE_LINE: &str = "GET /api/v1/teams/0b7e4a52-0000-4000-8000-000000000001/usage HTTP/1.1";

    /// The error `fabric agent-stream <words>` stops with while its arguments
    /// are read, before anything is sent.
    fn parse_error(words: &[&str]) -> String {
        match crate::commands::Cli::try_parse_from(
            ["fabric", "agent-stream"]
                .into_iter()
                .chain(words.iter().copied()),
        ) {
            Ok(_) => panic!("{words:?} was accepted"),
            Err(error) => error.to_string(),
        }
    }

    #[tokio::test]
    async fn limits_prints_the_team_spend_and_tokens_against_its_limits_then_each_member() {
        let (host, requests) = scripted_agent_stream(vec![GET_STORED, GET_USAGE]).await;
        let client = GatewayClient::for_agent_stream(host, TEST_ACCESS_TOKEN).unwrap();
        let report = limits_report(&client, TEAM_ID, Output::Table)
            .await
            .unwrap();
        assert!(report.notes.is_empty(), "{:?}", report.notes);
        assert_eq!(
            report
                .stdout
                .lines()
                .collect::<Vec<_>>(),
            [
                "THIS MONTH  USED    LIMIT",
                "spend       $12.50  $100.00",
                "tokens      1200    5000",
                "",
                "Members:",
                "ID     NAME  SPENT   TOKENS",
                "m-ada  Ada   $12.50  1200",
            ]
        );
        assert_eq!(start_lines(&requests), [TEAM_LINE, USAGE_LINE]);
        assert!(
            requests
                .lock()
                .unwrap()
                .iter()
                .all(|request| sends_bearer(request, TEST_ACCESS_TOKEN))
        );
    }

    #[test]
    fn limits_shows_a_stored_zero_budget_and_token_cap_as_no_limit() {
        let usage = serde_json::json!({"total_cost": 3.0, "total_tokens": 90,
            "monthly_budget_usd": 0.0, "monthly_token_cap": 0, "members": []});
        let lines = limits_lines(&usage, &[]);
        assert_eq!(lines[1..3], ["spend       $3.00  none (stored as 0)", "tokens      90     none (stored as 0)"]);
        let usage = serde_json::json!({"total_cost": 3.0, "total_tokens": 90,
            "monthly_budget_usd": 100.0, "monthly_token_cap": 5000, "members": []});
        assert_eq!(limits_lines(&usage, &[])[1..3], ["spend       $3.00  $100.00", "tokens      90     5000"]);
    }

    #[tokio::test]
    async fn limits_shows_none_for_an_unset_limit_and_notes_members_this_login_can_not_see() {
        let team = r#"{"id":"0b7e4a52-0000-4000-8000-000000000001","name":"Research","status":"enabled",
            "members":["m-ada","m-hidden-1","m-hidden-2"],"updated_at":"2026-11-02T00:00:00Z"}"#;
        let usage = r#"{"team_id":"0b7e4a52-0000-4000-8000-000000000001","name":"Research","total_cost":3.0,
            "total_tokens":90,"members":[{"member_id":"m-ada","label":"Ada","total_cost":1.0,"total_tokens":30}]}"#;
        let (host, _) = scripted_agent_stream(vec![
            ("GET /api/v1/teams/0b7e4a52-0000-4000-8000-000000000001", "HTTP/1.1 200 OK", team),
            ("GET /api/v1/teams/0b7e4a52-0000-4000-8000-000000000001/usage", "HTTP/1.1 200 OK", usage),
        ])
        .await;
        let client = GatewayClient::for_agent_stream(host, TEST_ACCESS_TOKEN).unwrap();
        let report = limits_report(&client, TEAM_ID, Output::Table)
            .await
            .unwrap();
        let lines: Vec<&str> = report
            .stdout
            .lines()
            .collect();
        assert_eq!(lines[1..3], ["spend       $3.00  none", "tokens      90     none"]);
        assert_eq!(
            report.notes,
            ["note: this login can't see 2 of the team's 3 members, so the table leaves them out and this login \
                 can't save the team's limits; the team's totals still count them"]
        );
    }

    #[tokio::test]
    async fn limits_notes_that_agent_stream_does_not_check_a_disabled_teams_limits() {
        let disabled = r#"{"id":"0b7e4a52-0000-4000-8000-000000000001","name":"Research","status":"disabled",
            "members":["m-ada"],"updated_at":"2026-11-02T00:00:00Z"}"#;
        let (host, _) = scripted_agent_stream(vec![
            ("GET /api/v1/teams/0b7e4a52-0000-4000-8000-000000000001", "HTTP/1.1 200 OK", disabled),
            GET_USAGE,
        ])
        .await;
        let client = GatewayClient::for_agent_stream(host, TEST_ACCESS_TOKEN).unwrap();
        let report = limits_report(&client, TEAM_ID, Output::Table)
            .await
            .unwrap();
        assert_eq!(
            report.notes,
            [format!("note: team '{TEAM_ID}' is disabled, so Agent Stream does not check its limits")]
        );
        assert!(
            report
                .stdout
                .starts_with("THIS MONTH"),
            "{}",
            report.stdout
        );
    }

    #[tokio::test]
    async fn limits_says_so_when_the_team_has_no_members() {
        let team = r#"{"id":"0b7e4a52-0000-4000-8000-000000000001","name":"Research","members":[]}"#;
        let usage = r#"{"team_id":"0b7e4a52-0000-4000-8000-000000000001","total_cost":0.0,"total_tokens":0,
            "members":[]}"#;
        let (host, _) = scripted_agent_stream(vec![
            ("GET /api/v1/teams/0b7e4a52-0000-4000-8000-000000000001", "HTTP/1.1 200 OK", team),
            ("GET /api/v1/teams/0b7e4a52-0000-4000-8000-000000000001/usage", "HTTP/1.1 200 OK", usage),
        ])
        .await;
        let client = GatewayClient::for_agent_stream(host, TEST_ACCESS_TOKEN).unwrap();
        let report = limits_report(&client, TEAM_ID, Output::Table)
            .await
            .unwrap();
        assert!(
            report
                .stdout
                .ends_with("Members:\nNo members listed."),
            "{}",
            report.stdout
        );
        assert!(report.notes.is_empty(), "{:?}", report.notes);
    }

    #[tokio::test]
    async fn limits_with_json_output_prints_the_usage_answer_as_it_is() {
        let (host, requests) = scripted_agent_stream(vec![GET_STORED, GET_USAGE]).await;
        let client = GatewayClient::for_agent_stream(host, TEST_ACCESS_TOKEN).unwrap();
        let report = limits_report(&client, TEAM_ID, Output::Json)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&report.stdout).unwrap(),
            serde_json::from_str::<Value>(USAGE).unwrap()
        );
        assert_eq!(start_lines(&requests), [TEAM_LINE, USAGE_LINE]);
    }

    #[tokio::test]
    async fn limits_refuses_a_deleted_team_without_reading_its_usage() {
        let (result, requests) = run_teams(
            &["teams", "limits", "t-gone"],
            vec![
                ("GET /api/v1/teams/t-gone", "HTTP/1.1 200 OK", DELETED_TEAM),
                ("GET /api/v1/teams/t-gone/usage", "HTTP/1.1 200 OK", USAGE),
            ],
        )
        .await;
        assert_eq!(error_text(result), "team 't-gone' is deleted, so Agent Stream no longer applies its limits");
        assert_eq!(start_lines(&requests), ["GET /api/v1/teams/t-gone HTTP/1.1"]);
    }

    #[tokio::test]
    async fn set_limits_sends_the_whole_team_with_only_the_limit_changed() {
        let (result, requests) =
            run_teams(&["teams", "set-limits", TEAM_ID, "--monthly-budget-usd", "250"], vec![GET_STORED, PUT_OK]).await;
        result.unwrap();
        assert_eq!(
            start_lines(&requests),
            [TEAM_LINE, TEAM_LINE, "PUT /api/v1/teams/0b7e4a52-0000-4000-8000-000000000001 HTTP/1.1"]
        );
        let mut expected: Value = serde_json::from_str(STORED).unwrap();
        expected["monthly_budget_usd"] = json!(250.0);
        assert_eq!(body_of(&requests, 2), expected);
    }

    #[tokio::test]
    async fn set_limits_clear_removes_the_limit_from_the_team_sent() {
        let (result, requests) = run_teams(
            &["teams", "set-limits", TEAM_ID, "--clear", "token-cap", "--monthly-budget-usd", "99.5"],
            vec![GET_STORED, PUT_OK],
        )
        .await;
        result.unwrap();
        let sent = body_of(&requests, 2);
        assert!(
            sent.get("monthly_token_cap")
                .is_none(),
            "{sent}"
        );
        assert_eq!(sent["monthly_budget_usd"], json!(99.5));
        assert_eq!(sent["members"], json!(["m-ada"]));
    }

    #[tokio::test]
    async fn set_limits_dry_run_sends_nothing_in_table_and_json_output() {
        for words in [
            &["teams", "set-limits", TEAM_ID, "--monthly-token-cap", "9000", "--dry-run"][..],
            &["-o", "json", "teams", "set-limits", TEAM_ID, "--clear", "budget", "--dry-run"],
        ] {
            let (result, requests) = run_teams(words, vec![GET_STORED, PUT_OK]).await;
            result.unwrap();
            assert_eq!(start_lines(&requests), [TEAM_LINE], "{words:?}");
        }
    }

    #[tokio::test]
    async fn set_limits_with_the_limits_the_team_already_has_sends_nothing() {
        for words in [
            &["teams", "set-limits", TEAM_ID, "--monthly-budget-usd", "100", "--monthly-token-cap", "5000"][..],
            &["-o", "json", "teams", "set-limits", TEAM_ID, "--monthly-budget-usd", "100.00"],
        ] {
            let (result, requests) = run_teams(words, vec![GET_STORED, PUT_OK]).await;
            result.unwrap();
            assert_eq!(start_lines(&requests), [TEAM_LINE], "{words:?}");
        }
        let unset = r#"{"id":"0b7e4a52-0000-4000-8000-000000000001","name":"Research","members":[],
            "updated_at":"2026-11-02T00:00:00Z"}"#;
        let null = r#"{"id":"0b7e4a52-0000-4000-8000-000000000001","name":"Research","members":[],
            "monthly_budget_usd":null,"monthly_token_cap":null,"updated_at":"2026-11-02T00:00:00Z"}"#;
        for stored in [unset, null] {
            let (result, requests) = run_teams(
                &["teams", "set-limits", TEAM_ID, "--clear", "budget", "--clear", "token-cap"],
                vec![("GET /api/v1/teams/0b7e4a52-0000-4000-8000-000000000001", "HTTP/1.1 200 OK", stored), PUT_OK],
            )
            .await;
            result.unwrap();
            assert_eq!(start_lines(&requests), [TEAM_LINE], "{stored}");
        }
    }

    #[test]
    fn a_budget_in_whole_cents_up_to_the_largest_is_accepted() {
        for (text, budget) in [("0.01", 0.01), (" 99.5 ", 99.5), ("250", 250.0), ("1000000000000", MAX_BUDGET_USD)] {
            assert_eq!(parse_budget(text), Ok(budget), "{text}");
        }
    }

    #[test]
    fn set_limits_refuses_bad_values_and_a_missing_change_while_reading_its_arguments() {
        let cases: [(&[&str], &str); 12] = [
            (&["--monthly-budget-usd", "1e308"], "must be a number of US dollars"),
            (&["--monthly-budget-usd", "2.5e1"], "must be a number of US dollars"),
            (&["--monthly-budget-usd", "1000000000000.01"], "a budget can't be more than 1000000000000 US dollars"),
            (&["--monthly-budget-usd", "0"], "Agent Stream reads a budget of 0 as no budget; use `--clear budget`"),
            (&["--monthly-budget-usd", "0.004"], "a budget is in whole cents, so give at most two decimals"),
            (&["--monthly-budget-usd", "99.999"], "a budget is in whole cents, so give at most two decimals"),
            (&["--monthly-budget-usd", "-5"], "a budget can't be negative"),
            (&["--monthly-budget-usd", "NaN"], "must be a number of US dollars"),
            (&["--monthly-budget-usd", "inf"], "must be a number of US dollars"),
            (&["--monthly-token-cap", "0"], "Agent Stream reads a token cap of 0 as no cap; use `--clear token-cap`"),
            (&["--monthly-token-cap", "1.5"], "must be a whole number from 1 to 18446744073709551615"),
            (&["--dry-run"], "required arguments were not provided"),
        ];
        for (flags, expected) in cases {
            let mut words = vec!["teams", "set-limits", TEAM_ID];
            words.extend_from_slice(flags);
            let text = parse_error(&words);
            assert!(text.contains(expected), "{flags:?}: {text}");
        }
    }

    #[tokio::test]
    async fn set_limits_refuses_a_flag_and_a_clear_of_the_same_limit_before_connecting() {
        let dir = tempfile::tempdir().unwrap();
        let error = super::super::dispatch_with(
            stream_args(&["teams", "set-limits", TEAM_ID, "--monthly-budget-usd", "10", "--clear", "budget"]),
            Config::default(),
            &UnusedKeyring,
            &dir.path()
                .join("agent-stream.toml"),
        )
        .await
        .unwrap_err();
        assert_eq!(
            format!("{error:#}"),
            "--monthly-budget-usd and --clear budget both change the same limit; give one of them"
        );
    }

    /// `teams set-limits` arguments for the team [`TEAM_ID`].
    fn set_limits_args(
        monthly_budget_usd: Option<f64>,
        clear: Vec<TeamLimit>,
        dry_run: bool,
    ) -> SetLimitsArgs {
        SetLimitsArgs {
            id: TEAM_ID.to_owned(),
            monthly_budget_usd,
            monthly_token_cap: None,
            clear,
            dry_run,
        }
    }

    #[tokio::test]
    async fn set_limits_prints_the_changes_of_a_dry_run_in_table_and_json_output() {
        let (host, requests) = scripted_agent_stream(vec![GET_STORED]).await;
        let client = GatewayClient::for_agent_stream(host, TEST_ACCESS_TOKEN).unwrap();
        let args = set_limits_args(Some(250.0), vec![TeamLimit::TokenCap], true);
        let table = set_limits_text(&client, &args, Output::Table)
            .await
            .unwrap();
        assert_eq!(
            table.as_deref(),
            Some(
                "Changes:\n  monthly_budget_usd: 100.0 -> 250.0\n  monthly_token_cap: 5000 -> (absent)\n\nDry run: nothing was saved."
            )
        );
        let preview: Value = serde_json::from_str(
            &set_limits_text(&client, &args, Output::Json)
                .await
                .unwrap()
                .expect("a dry run prints its changes"),
        )
        .unwrap();
        assert_eq!(preview["dry_run"], json!(true));
        assert_eq!(preview["after"]["monthly_budget_usd"], json!(250.0));
        assert!(
            preview["after"]
                .get("monthly_token_cap")
                .is_none(),
            "{preview}"
        );
        assert_eq!(start_lines(&requests), [TEAM_LINE, TEAM_LINE]);
    }

    #[tokio::test]
    async fn set_limits_prints_nothing_when_the_team_already_matches_and_the_changes_after_a_save() {
        let (host, requests) = scripted_agent_stream(vec![GET_STORED, PUT_OK]).await;
        let client = GatewayClient::for_agent_stream(host, TEST_ACCESS_TOKEN).unwrap();
        let matching = set_limits_args(Some(100.0), Vec::new(), false);
        assert_eq!(
            set_limits_text(&client, &matching, Output::Table)
                .await
                .unwrap(),
            None
        );
        let stored_json = set_limits_text(&client, &matching, Output::Json)
            .await
            .unwrap()
            .expect("--output json prints the team as it is");
        assert_eq!(
            serde_json::from_str::<Value>(&stored_json).unwrap(),
            serde_json::from_str::<Value>(STORED).unwrap()
        );
        assert_eq!(start_lines(&requests), [TEAM_LINE, TEAM_LINE]);

        let saved = set_limits_text(&client, &set_limits_args(None, vec![TeamLimit::Budget], false), Output::Table)
            .await
            .unwrap();
        assert_eq!(
            saved,
            Some(format!("Changes:\n  monthly_budget_usd: 100.0 -> (absent)\nUpdated team, id: '{TEAM_ID}'"))
        );
    }

    #[tokio::test]
    async fn a_set_limits_refused_over_a_member_says_every_member_must_exist_and_be_visible_to_this_login() {
        let refused = (
            "PUT /api/v1/teams/0b7e4a52-0000-4000-8000-000000000001",
            "HTTP/1.1 400 Bad Request",
            MEMBER_NOT_ACCESSIBLE,
        );
        let (result, requests) =
            run_teams(&["teams", "set-limits", TEAM_ID, "--monthly-token-cap", "9000"], vec![GET_STORED, refused])
                .await;
        let text = error_text(result);
        assert!(text.contains(MEMBER_NOT_ACCESSIBLE), "{text}");
        assert!(
            text.ends_with(&format!(
                "; Agent Stream checks every member of the team on each save, so every member must still exist, \
                 must not belong to a tenant other than the team's, and must be visible to this login. `fabric \
                 agent-stream teams limits {TEAM_ID}` says how many this login can't see"
            )),
            "{text}"
        );
        assert_eq!(
            start_lines(&requests),
            [TEAM_LINE, TEAM_LINE, "PUT /api/v1/teams/0b7e4a52-0000-4000-8000-000000000001 HTTP/1.1"]
        );
    }

    #[test]
    fn explain_member_refusal_leaves_a_team_with_no_members_and_other_refusals_as_they_are() {
        let refusal = || status_error(StatusCode::BAD_REQUEST, MEMBER_NOT_ACCESSIBLE.to_owned());
        let alone = refusal().to_string();
        assert_eq!(explain_member_refusal(refusal(), &json!({"members": []}), TEAM_ID).to_string(), alone);
        let stored: Value = serde_json::from_str(STORED).unwrap();
        let other = status_error(StatusCode::BAD_REQUEST, "Invalid team: name is empty".to_owned());
        let other_text = other.to_string();
        assert_eq!(explain_member_refusal(other, &stored, TEAM_ID).to_string(), other_text);
    }

    #[tokio::test]
    async fn set_limits_stops_when_the_team_was_saved_after_it_was_read_and_refuses_a_deleted_team() {
        let (result, requests) = run_teams(
            &["teams", "set-limits", TEAM_ID, "--monthly-token-cap", "9000"],
            vec![
                GET_STORED,
                ("GET /api/v1/teams/0b7e4a52-0000-4000-8000-000000000001", "HTTP/1.1 200 OK", STORED_LATER),
                PUT_OK,
            ],
        )
        .await;
        assert!(error_text(result).contains("saved by someone else"));
        assert_eq!(start_lines(&requests), [TEAM_LINE, TEAM_LINE]);

        let (result, requests) = run_teams(
            &["teams", "set-limits", "t-gone", "--monthly-token-cap", "9000"],
            vec![("GET /api/v1/teams/t-gone", "HTTP/1.1 200 OK", DELETED_TEAM)],
        )
        .await;
        assert_eq!(error_text(result), "team 't-gone' is deleted, so it can't be changed");
        assert_eq!(start_lines(&requests), ["GET /api/v1/teams/t-gone HTTP/1.1"]);
    }

    #[tokio::test]
    async fn a_set_limits_agent_stream_never_answers_says_the_team_may_be_saved_and_how_to_check() {
        let (host, requests) = super::super::records::tests::answering_reads_dropping_writes(STORED).await;
        let (saved, credentials) = saved_login(&host, TEST_ACCESS_TOKEN);
        let result =
            run_stream(&["teams", "set-limits", TEAM_ID, "--monthly-budget-usd", "250"], saved, &credentials).await;
        let text = error_text(result);
        assert!(
            text.starts_with(&format!(
                "no answer came back from Agent Stream, so team '{TEAM_ID}' may have been saved; check with \
                 `fabric agent-stream teams get {TEAM_ID}` before running the command again: "
            )),
            "{text}"
        );
        assert_eq!(
            requests
                .lock()
                .unwrap()
                .last()
                .map(String::as_str),
            Some("PUT /api/v1/teams/0b7e4a52-0000-4000-8000-000000000001 HTTP/1.1")
        );
    }

    #[test]
    fn create_and_update_file_refusals_point_to_set_limits_only_for_the_limits_it_sets() {
        let budget = json!({"monthly_budget_usd": 10});
        assert_eq!(
            format!("{:#}", records::refuse_kept_on_create(TEAMS, &budget).unwrap_err()),
            "`monthly_budget_usd` can't be set when a team is created; set it with `fabric agent-stream teams \
             set-limits` once the team exists"
        );
        assert_eq!(
            format!("{:#}", records::refuse_kept_on_create(MEMBERS, &budget).unwrap_err()),
            "`monthly_budget_usd` can't be set when a member is created; the CLI does not set it"
        );
        let rate = json!({"requests_per_minute": 10});
        assert!(
            format!("{:#}", records::refuse_kept_on_create(MEMBERS, &rate).unwrap_err())
                .ends_with("set it with `fabric agent-stream members set-limits` once the member exists")
        );

        let stored: Value = serde_json::from_str(STORED).unwrap();
        let mut document = stored.clone();
        document["monthly_token_cap"] = json!(1);
        let text = format!("{:#}", records::replacement(TEAMS, document, &stored, TEAM_ID).unwrap_err());
        assert!(text.ends_with(", and change it with `fabric agent-stream teams set-limits`"), "{text}");
    }

    #[tokio::test]
    async fn a_create_a_proxy_answers_with_504_says_the_team_may_exist() {
        let (result, requests) = run_teams(
            &["teams", "create", "--name", "Research", "--member", "m-ada"],
            vec![("POST /api/v1/teams", "HTTP/1.1 504 Gateway Timeout", "<html>504 Gateway Time-out</html>")],
        )
        .await;
        let text = error_text(result);
        assert!(text.starts_with("Agent Stream gave no answer, so the team may have been created anyway"), "{text}");
        assert_eq!(start_lines(&requests), ["POST /api/v1/teams HTTP/1.1"]);
    }

    #[tokio::test]
    async fn a_create_agent_stream_never_answers_says_the_team_may_exist_and_what_to_check() {
        let (host, requests) = super::super::records::tests::answering_reads_dropping_writes("[]").await;
        let (saved, credentials) = saved_login(&host, TEST_ACCESS_TOKEN);
        let result =
            run_stream(&["teams", "create", "--name", "Research", "--member", "m-ada"], saved, &credentials).await;
        let text = error_text(result);
        assert!(
            text.starts_with(
                "Agent Stream gave no answer, so the team may have been created anyway; Agent Stream allows two \
                 teams with one name, so check `fabric agent-stream teams list` before running this again: "
            ),
            "{text}"
        );
        assert_eq!(
            requests
                .lock()
                .unwrap()
                .as_slice(),
            ["POST /api/v1/teams HTTP/1.1"]
        );
    }

    const DELETE_OK: Route =
        ("DELETE /api/v1/teams/0b7e4a52-0000-4000-8000-000000000001", "HTTP/1.1 204 No Content", "");

    /// Runs `fabric agent-stream <words>`, a `teams` command, against
    /// `routes`, with every confirmation answered by `prompter`. Returns the
    /// result, the requests, and the host.
    async fn run_teams_answering(
        words: &[&str],
        routes: Vec<Route>,
        prompter: &mut ScriptedPrompter,
    ) -> (Result<()>, Arc<Mutex<Vec<String>>>, String) {
        let (host, requests) = scripted_agent_stream(routes).await;
        let super::super::AgentStreamCommand::Teams { command } = stream_args(words).command else {
            panic!("{words:?} is not a teams command");
        };
        let result = run_with(command, Output::Table, async || test_client(&host), prompter).await;
        (result, requests, host)
    }

    #[tokio::test]
    async fn a_declined_delete_names_the_team_and_its_usage_metrics_and_sends_no_delete() {
        let mut prompter = ScriptedPrompter::answering(false);

        let (result, requests, host) =
            run_teams_answering(&["teams", "delete", TEAM_ID], vec![GET_STORED, DELETE_OK], &mut prompter).await;

        result.expect("a declined delete is not an error");
        assert_eq!(
            prompter.questions,
            [format!("Delete team 'Research' ({TEAM_ID}) on {host} and its usage metrics?")]
        );
        assert_eq!(prompter.aborted, [format!("Aborted. Team '{TEAM_ID}' was not deleted.")]);
        assert_eq!(start_lines(&requests), [format!("GET /api/v1/teams/{TEAM_ID} HTTP/1.1")]);
    }

    #[tokio::test]
    async fn a_confirmed_delete_is_sent_and_yes_sends_it_without_asking_or_reading() {
        let mut prompter = ScriptedPrompter::answering(true);
        let (result, requests, _) =
            run_teams_answering(&["teams", "delete", TEAM_ID], vec![GET_STORED, DELETE_OK], &mut prompter).await;
        result.expect("the delete is confirmed");
        assert_eq!(prompter.questions.len(), 1);
        assert_eq!(
            start_lines(&requests),
            [format!("GET /api/v1/teams/{TEAM_ID} HTTP/1.1"), format!("DELETE /api/v1/teams/{TEAM_ID} HTTP/1.1")]
        );

        let mut prompter = ScriptedPrompter::answering(false);
        let (result, requests, _) =
            run_teams_answering(&["teams", "delete", TEAM_ID, "-y"], vec![GET_STORED, DELETE_OK], &mut prompter).await;
        result.expect("-y deletes");
        assert!(prompter.questions.is_empty());
        assert_eq!(start_lines(&requests), [format!("DELETE /api/v1/teams/{TEAM_ID} HTTP/1.1")]);
    }
}
