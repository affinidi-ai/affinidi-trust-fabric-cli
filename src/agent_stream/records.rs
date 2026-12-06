//! What the Agent Stream member, team, and prompt template commands share:
//! checking an id before it goes into a path, checking field names, the
//! `update --file` replacement, reading and writing limits, and the save every
//! change goes through.
//!
//! Agent Stream replaces a whole member, team, or prompt template on each save
//! and has no version check, so a change reads the record, makes the change on
//! this machine, reads the record again to stop if it was saved meanwhile, and
//! sends the whole record back.

use std::collections::BTreeSet;

use anyhow::{Context, Result, anyhow, bail};
use reqwest::{Method, StatusCode};
use serde_json::{Map, Value, json};

use super::prompt_content::{self, Item};
use crate::{
    client::{GatewayClient, pretty_json_for_terminal, response_status, sanitize_for_terminal, sanitize_whole},
    commands::{MASKED_VALUE, Output, confirmation_line, entity_path},
    surface_validate::{self, Change},
    tables,
};

/// Names a record already read in a confirmation question, as
/// `describe_target` does from the record's route: `'name' (id) on host`, or
/// `id on host` when `record` has no `name`.
pub fn named_target(
    client: &GatewayClient,
    record: &Value,
    id: &str,
) -> String {
    let id = sanitize_whole(id);
    let host = sanitize_for_terminal(client.host());
    match record
        .get("name")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
    {
        Some(name) => format!("'{}' ({id}) on {host}", sanitize_for_terminal(name)),
        None => format!("{id} on {host}"),
    }
}

/// Longest id the CLI puts in a record's path. For prompt templates this is
/// Agent Stream's own rule; for members and teams, whose ids Agent Stream
/// assigns, it only keeps a mistyped argument out of the path.
const MAX_ID_LEN: usize = 128;

/// The fields of a member or team `update --file` document that are replaced
/// with the stored ones, because Agent Stream sets them and a copy should not
/// change them: `auto_provisioned` marks a member Agent Stream created itself,
/// and `test_fixture` marks a record for the test-mode purge.
pub const MEMBER_AND_TEAM_SET_BY_AGENT_STREAM: &[&str] =
    &["created_at", "updated_at", "tenant_id", "system", "auto_provisioned", "test_fixture"];

/// One kind of record: where Agent Stream serves it, and how messages name
/// it.
#[derive(Clone, Copy, Debug)]
pub struct Kind {
    /// The API path of the collection, such as `/v1/members`.
    pub path: &'static str,
    /// The record's name in messages, such as `member` or `prompt template`.
    pub noun: &'static str,
    /// A shorter name for the same record, for a message that has named it
    /// already, such as `template`.
    pub short: &'static str,
    /// The command group, such as `members`.
    pub group: &'static str,
    /// The fields `create` and `update` never change, such as a member's
    /// budget and limits: `update` keeps them, `update --file` refuses a
    /// change to them, and `create` refuses them.
    pub kept: &'static [&'static str],
    /// The fields of `kept` that `set-limits` changes.
    pub limits: &'static [&'static str],
    /// The fields Agent Stream sets, which `update --file` replaces with the
    /// stored ones, with a note for each the file had changed.
    pub set_by_agent_stream: &'static [&'static str],
    /// Whether `get` prints only the record's JSON in table output, so its
    /// output can go straight to `update --file`. `teams get` adds a members
    /// table, so a copy to edit needs `--output json`.
    pub get_prints_only_json: bool,
    /// The content `get` hides unless given `--reveal`, as `prompts get`
    /// hides each version's messages, so a copy to edit needs `--reveal`. The
    /// --output json of a save and of a dry run hides it too.
    pub hidden_content: Option<Item>,
}

impl Kind {
    /// The API path of the record `id`, once `id` is one Agent Stream could
    /// have given.
    pub fn record_path(
        self,
        id: &str,
    ) -> Result<String> {
        check_id(self, id).map_err(|error| anyhow!("{error}; see `fabric agent-stream {} list`", self.group))?;
        Ok(entity_path(self.path, id))
    }

    /// The command that sets `field`, when it is one of [`Kind::limits`].
    fn limits_command(
        self,
        field: &str,
    ) -> Option<String> {
        self.limits
            .contains(&field)
            .then(|| format!("fabric agent-stream {} set-limits", self.group))
    }

    /// The command that prints a copy of the record `id` to edit and give to
    /// `update --file`.
    pub fn fresh_copy_command(
        self,
        id: &str,
    ) -> String {
        let json = if self.get_prints_only_json {
            ""
        } else {
            " --output json"
        };
        let reveal = if self.hidden_content.is_some() {
            " --reveal"
        } else {
            ""
        };
        format!("fabric agent-stream {} get {id}{json}{reveal}", self.group)
    }

    /// The record `id` as a save or a dry run prints it with --output json:
    /// with the [`Kind::hidden_content`] replaced with [`MASKED_VALUE`], and
    /// a note on standard error saying how to read it, when it has any. A
    /// copy of it given back to --file is refused, as a copy of a `get`
    /// without `--reveal` is.
    pub fn shown(
        self,
        record: &Value,
        id: &str,
    ) -> Value {
        let mut shown = record.clone();
        if let Some(item) = self.hidden_content
            && prompt_content::mask(&mut shown, item, MASKED_VALUE) > 0
        {
            eprintln!("note: hid {}; read them with `{}`", item.hidden_part(), self.fresh_copy_command(id));
        }
        shown
    }

    /// Reads the record `id` as Agent Stream has it now.
    pub async fn read(
        self,
        client: &GatewayClient,
        id: &str,
    ) -> Result<Value> {
        let record = client
            .request(Method::GET, &self.record_path(id)?, None)
            .await?;
        if !record.is_object() {
            bail!("Agent Stream did not answer with a {} for '{id}'", self.noun);
        }
        Ok(record)
    }
}

/// Refuses an id that is empty, longer than [`MAX_ID_LEN`], or holds anything
/// but ASCII letters, digits, `-` and `_`, before it is put in a path. For
/// prompt templates these are Agent Stream's rules; for members and teams
/// they are the CLI's own, which Agent Stream's ids (UUIDs, and names such as
/// `anonymous`) all pass. The error gives only the rule, since the id may be
/// a new one; [`Kind::record_path`] adds where to find existing ids.
pub fn check_id(
    kind: Kind,
    id: &str,
) -> Result<()> {
    let allowed = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
    if id.is_empty() || id.len() > MAX_ID_LEN || !id.chars().all(allowed) {
        bail!(
            "{} id '{}' must be 1 to {MAX_ID_LEN} letters, digits, '-', or '_'",
            kind.noun,
            sanitize_for_terminal(id)
        );
    }
    Ok(())
}

/// A field's value, with `null` counted as absent.
pub fn present(value: Option<&Value>) -> Option<&Value> {
    value.filter(|value| !value.is_null())
}

/// The field names known at one level: `fields`, and every name the stored
/// `objects` at that level have, for a field a newer Agent Stream added.
pub fn known_names<'a>(
    fields: &[&str],
    objects: impl Iterator<Item = &'a Value>,
) -> BTreeSet<String> {
    let mut known: BTreeSet<String> = fields
        .iter()
        .map(|field| (*field).to_owned())
        .collect();
    for object in objects {
        if let Some(object) = object.as_object() {
            known.extend(object.keys().cloned());
        }
    }
    known
}

/// Refuses a field name outside `known`, naming where it was found: Agent
/// Stream drops a field it does not know without an error, so a mistyped
/// name would be lost.
pub fn check_fields(
    fields: &Map<String, Value>,
    known: &BTreeSet<String>,
    place: &str,
) -> Result<()> {
    if let Some(unknown) = fields
        .keys()
        .find(|name| !known.contains(name.as_str()))
    {
        // Known names include ones the stored record has, which come from
        // Agent Stream, so each is made safe for the terminal.
        let names: Vec<String> = known
            .iter()
            .map(|name| sanitize_for_terminal(name))
            .collect();
        bail!(
            "{place} has a field Agent Stream does not know, '{}', which it would drop without an error; known \
             fields are {}",
            sanitize_for_terminal(unknown),
            names.join(", ")
        );
    }
    Ok(())
}

/// The --file document of `update`, refused when it names another record or
/// was read before the stored record was last saved, with the fields Agent
/// Stream keeps set back to the stored ones.
pub fn replacement(
    kind: Kind,
    mut document: Value,
    before: &Value,
    id: &str,
) -> Result<Value> {
    let Some(fields) = document.as_object_mut() else {
        bail!("the --file document must be a JSON object");
    };
    match present(fields.get("id")) {
        None => {
            fields.insert("id".to_owned(), Value::String(id.to_owned()));
        }
        Some(Value::String(given)) if given == id => {}
        Some(other) => {
            bail!("the --file document is for {} {}, not '{id}'", kind.noun, sanitize_for_terminal(&other.to_string()))
        }
    }
    if present(fields.get("updated_at")) != present(before.get("updated_at")) {
        bail!(
            "the --file document's updated_at does not match {noun} '{id}' as stored, so it was read before \
             another save or is not from `{group} get`; start again from `{copy}`",
            noun = kind.noun,
            group = kind.group,
            copy = kind.fresh_copy_command(id)
        );
    }
    for &field in kind.set_by_agent_stream {
        if present(fields.get(field)).is_some() && !same_value(fields.get(field), before.get(field)) {
            eprintln!("note: the `{field}` in --file was replaced with the stored one");
        }
        match before.get(field) {
            Some(value) => fields.insert(field.to_owned(), value.clone()),
            None => fields.remove(field),
        };
    }
    for field in kind.kept {
        let given = fields.get(*field);
        if given.is_some() && !same_value(given, before.get(*field)) {
            bail!(
                "update --file can't change the {noun}'s `{field}`; budgets and limits are kept as stored, so set it \
                 back to the value `{group} get` shows{}",
                kind.limits_command(field)
                    .map_or_else(String::new, |command| format!(", and change it with `{command}`")),
                noun = kind.noun,
                group = kind.group
            );
        }
        match before.get(*field) {
            Some(stored) => fields.insert((*field).to_owned(), stored.clone()),
            None => fields.remove(*field),
        };
    }
    Ok(document)
}

/// Whether two field values are the same once a `null` counts as absent and
/// numbers are compared by value, so `50` and `50.0` match.
fn same_value(
    given: Option<&Value>,
    stored: Option<&Value>,
) -> bool {
    match (present(given), present(stored)) {
        (Some(Value::Number(given)), Some(Value::Number(stored))) => given.as_f64() == stored.as_f64(),
        (given, stored) => given == stored,
    }
}

/// Refuses a new record that sets a field these commands never change.
pub fn refuse_kept_on_create(
    kind: Kind,
    record: &Value,
) -> Result<()> {
    if let Some(field) = kind
        .kept
        .iter()
        .find(|field| present(record.get(**field)).is_some())
    {
        bail!(
            "`{field}` can't be set when a {noun} is created; {}",
            kind.limits_command(field)
                .map_or_else(
                    || "the CLI does not set it".to_owned(),
                    |command| format!("set it with `{command}` once the {} exists", kind.noun)
                ),
            noun = kind.noun
        );
    }
    Ok(())
}

/// Refuses a change to a record Agent Stream keeps marked deleted.
pub fn refuse_deleted(
    kind: Kind,
    record: &Value,
    id: &str,
) -> Result<()> {
    if text_field(record, "status") == "deleted" {
        bail!("{} '{id}' is deleted, so it can't be changed", kind.noun);
    }
    Ok(())
}

/// The statuses `update --status` can set on a member or a team.
#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub enum Status {
    Enabled,
    Disabled,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
        }
    }
}

/// Refuses a `status` Agent Stream would refuse, or `deleted`, which only
/// `delete` sets.
pub fn check_status(
    kind: Kind,
    fields: &Map<String, Value>,
) -> Result<()> {
    match present(fields.get("status")) {
        None => Ok(()),
        Some(Value::String(status)) if status == "enabled" || status == "disabled" => Ok(()),
        Some(Value::String(status)) if status == "deleted" => {
            bail!("a {} can't be saved as deleted; use `fabric agent-stream {} delete`", kind.noun, kind.group)
        }
        Some(other) => bail!(
            "the {}'s `status` must be \"enabled\" or \"disabled\", not {}",
            kind.noun,
            sanitize_for_terminal(&other.to_string())
        ),
    }
}

/// The new record `create` sends: `record` with an empty `id`, which Agent
/// Stream replaces with one of its own.
pub fn with_empty_id(
    kind: Kind,
    mut record: Value,
) -> Result<Value> {
    let Some(fields) = record.as_object_mut() else {
        bail!("a {} must be a JSON object", kind.noun);
    };
    fields.insert("id".to_owned(), Value::String(String::new()));
    Ok(record)
}

/// What `create --dry-run` prints: the record, or with --output json the
/// preview `update --dry-run` prints, with a note on standard error in table
/// output.
pub fn print_create_preview(
    record: &Value,
    output: Output,
) -> Result<()> {
    let printed = match output {
        Output::Table => pretty_json_for_terminal(record)?,
        Output::Json => preview(&Changes::of_fields(&surface_validate::changes(&json!({}), record)), record, output)?,
    };
    println!("{printed}");
    if let Output::Table = output {
        eprintln!("Dry run: nothing was sent.");
    }
    Ok(())
}

/// How to try a change again after someone else saved the record first.
#[derive(Clone, Copy, Debug)]
pub enum Retry {
    /// The change came from flags, so running the command again applies it
    /// to the record as it is now.
    RunAgain,
    /// The change is a whole --file document, which would undo the other
    /// save, so it has to be made again on a fresh copy.
    FreshFile,
}

impl Retry {
    /// [`Retry::FreshFile`] for a change from --file, else
    /// [`Retry::RunAgain`].
    pub fn for_file(file_given: bool) -> Self {
        if file_given {
            Self::FreshFile
        } else {
            Self::RunAgain
        }
    }

    fn advice(
        self,
        kind: Kind,
        id: &str,
    ) -> String {
        match self {
            Self::RunAgain => format!("run the command again to apply the change to the {} as it is now", kind.short),
            Self::FreshFile => format!(
                "get a fresh copy with `{}`, apply the change to it, and update again",
                kind.fresh_copy_command(id)
            ),
        }
    }
}

/// The changes a save makes, as table output and a dry run's --output json
/// list them.
#[derive(Debug, Default)]
pub struct Changes {
    /// One line per change, such as `  name: "a" -> "b"`.
    lines: Vec<String>,
    /// The same changes as JSON objects.
    listed: Vec<Value>,
}

impl Changes {
    /// Changes listed one field at a time, `path`, `before` and `after`.
    pub fn of_fields(changes: &[Change]) -> Self {
        Self {
            lines: changes
                .iter()
                .map(|change| {
                    format!(
                        "  {}: {} -> {}",
                        tables::flatten_capped(&change.path),
                        describe(change.before.as_ref()),
                        describe(change.after.as_ref())
                    )
                })
                .collect(),
            listed: changes
                .iter()
                .map(|change| json!({ "path": change.path, "before": change.before, "after": change.after }))
                .collect(),
        }
    }

    /// Adds one change, as its table line and its JSON object.
    pub fn push(
        &mut self,
        line: String,
        listed: Value,
    ) {
        self.lines.push(line);
        self.listed.push(listed);
    }

    /// Adds every change of `other`, after the ones already here.
    pub fn extend(
        &mut self,
        other: Changes,
    ) {
        self.lines.extend(other.lines);
        self.listed
            .extend(other.listed);
    }

    /// Whether the save changes nothing.
    pub fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }

    /// The table lines, one per change.
    #[cfg(test)]
    pub fn lines(&self) -> &[String] {
        &self.lines
    }
}

/// Saves `after` in place of the record `before`, read as `id`, listing its
/// changes field by field: [`save_listed`], printed.
#[allow(clippy::too_many_arguments)]
pub async fn save(
    client: &GatewayClient,
    kind: Kind,
    id: &str,
    before: &Value,
    after: Value,
    dry_run: bool,
    retry: Retry,
    output: Output,
) -> Result<()> {
    if let Some(text) = save_text(client, kind, id, before, after, dry_run, retry, output).await? {
        println!("{text}");
    }
    Ok(())
}

/// [`save`] without the printing: the text it puts on standard output, or
/// `None` when it prints nothing there. Notes still go to standard error.
#[allow(clippy::too_many_arguments)]
pub async fn save_text(
    client: &GatewayClient,
    kind: Kind,
    id: &str,
    before: &Value,
    after: Value,
    dry_run: bool,
    retry: Retry,
    output: Output,
) -> Result<Option<String>> {
    let changes = Changes::of_fields(&surface_validate::changes(before, &after));
    save_listed(client, kind, id, before, after, &changes, dry_run, retry, output).await
}

/// Saves `after` in place of the record `before`, read as `id`, and returns
/// the text to print on standard output, if any. `changes` is what differs,
/// as the caller lists it. On a dry run it returns the changes and sends
/// nothing. With no change it sends nothing. Otherwise it reads the record
/// again and stops if it was saved by someone else since `before` was read,
/// saying what to do as `retry` says, then sends the whole record. Agent
/// Stream answers the save with the record as stored, `updated_at` included,
/// so --output json prints that answer, which can go straight back to --file
/// unless the kind has [`Kind::hidden_content`]: it is hidden there, as in a
/// dry run's `after`, by [`Kind::shown`].
#[allow(clippy::too_many_arguments)]
pub async fn save_listed(
    client: &GatewayClient,
    kind: Kind,
    id: &str,
    before: &Value,
    after: Value,
    changes: &Changes,
    dry_run: bool,
    retry: Retry,
    output: Output,
) -> Result<Option<String>> {
    if dry_run {
        let after = match output {
            Output::Json => kind.shown(&after, id),
            Output::Table => after,
        };
        return preview(changes, &after, output).map(Some);
    }
    if changes.is_empty() {
        eprintln!("{} '{id}' already matches, so nothing was sent.", capitalised(kind.noun));
        return match output {
            Output::Json => pretty_json_for_terminal(&kind.shown(before, id)).map(Some),
            Output::Table => Ok(None),
        };
    }
    let current = kind.read(client, id).await?;
    if present(current.get("updated_at")) != present(before.get("updated_at")) {
        bail!(
            "{} '{id}' was saved by someone else after it was read, so nothing was saved; {}",
            kind.noun,
            retry.advice(kind, id)
        );
    }
    let path = kind.record_path(id)?;
    let saved = client
        .request(Method::PUT, &path, Some(after))
        .await
        .map_err(|error| unanswered_write(error, || lost_save_advice(kind, id)))?;
    match output {
        Output::Table => {
            Ok(Some(format!("{}\n{}", change_summary(changes), confirmation_line("Updated", kind.noun, id))))
        }
        Output::Json => pretty_json_for_terminal(&kind.shown(&saved, id)).map(Some),
    }
}

/// What a lost answer to the save of record `id` adds to the error: the save
/// may have landed, so check before running the command again.
pub fn lost_save_advice(
    kind: Kind,
    id: &str,
) -> String {
    format!(
        "no answer came back from Agent Stream, so {noun} '{id}' may have been saved; check with `fabric agent-stream \
         {group} get {id}` before running the command again",
        noun = kind.noun,
        group = kind.group
    )
}

/// A failed write, with `advice` added when Agent Stream's answer was lost,
/// such as after a timeout, a dropped connection, or a proxy's 502 or 504:
/// the write may then have been applied anyway, and running the command again
/// could repeat it. An answer from Agent Stream, such as a refusal, is
/// returned as it is.
pub fn unanswered_write(
    error: anyhow::Error,
    advice: impl FnOnce() -> String,
) -> anyhow::Error {
    if !answer_lost(&error) {
        return error;
    }
    error.context(advice())
}

/// Whether Agent Stream's answer to a write was lost: no HTTP answer came
/// back, or a proxy in front of Agent Stream answered 502 or 504, which
/// Agent Stream's own routes never do. The write may have been applied.
fn answer_lost(error: &anyhow::Error) -> bool {
    matches!(response_status(error), None | Some(StatusCode::BAD_GATEWAY | StatusCode::GATEWAY_TIMEOUT))
}

/// What a dry run prints: the changes, or with --output json the changes and
/// the whole record that would be sent.
pub fn preview(
    changes: &Changes,
    after: &Value,
    output: Output,
) -> Result<String> {
    match output {
        Output::Json => {
            pretty_json_for_terminal(&json!({ "dry_run": true, "changes": changes.listed, "after": after }))
        }
        Output::Table => Ok(format!("{}\n\nDry run: nothing was saved.", change_summary(changes))),
    }
}

/// `Changes:` and one line per change, or `  none`, as table output prints
/// them after a save.
pub fn change_summary(changes: &Changes) -> String {
    let mut lines = vec!["Changes:".to_owned()];
    if changes.is_empty() {
        lines.push("  none".to_owned());
    }
    lines.extend(changes.lines.iter().cloned());
    lines.join("\n")
}

/// A field's value on one line, safe for the terminal, or `(absent)`.
fn describe(value: Option<&Value>) -> String {
    value.map_or_else(|| "(absent)".to_owned(), |value| tables::flatten_capped(&value.to_string()))
}

/// A whole-number limit given on the command line, from 1 to `max`, the
/// largest `T` holds. 0 is refused with `zero_advice`, which says what to run
/// instead, because Agent Stream reads 0 differently from one limit to the
/// next.
pub fn parse_count<T: TryFrom<u64>>(
    text: &str,
    max: u64,
    zero_advice: &str,
) -> std::result::Result<T, String> {
    let out_of_range = || format!("must be a whole number from 1 to {max}");
    let count = text
        .trim()
        .parse::<u64>()
        .map_err(|_| out_of_range())?;
    if count == 0 {
        return Err(format!("0 is refused: {zero_advice}"));
    }
    if count > max {
        return Err(out_of_range());
    }
    T::try_from(count).map_err(|_| out_of_range())
}

/// A limit's value in table output: the number, or `none` when it is not
/// set.
pub fn limit_cell(value: Option<&Value>) -> String {
    present(value).map_or_else(|| "none".to_owned(), |value| tables::table_cell(&value.to_string()))
}

/// What a `limits` command prints: the text for standard output, and the
/// notes for standard error.
#[derive(Debug)]
pub struct LimitsReport {
    pub stdout: String,
    pub notes: Vec<String>,
}

impl LimitsReport {
    /// Prints the notes to standard error, then the text to standard output.
    pub fn print(&self) {
        for note in &self.notes {
            eprintln!("{note}");
        }
        println!("{}", self.stdout);
    }
}

/// A limit `set-limits` changes, named three ways: the record field that
/// holds it, the flag that sets it, and the name `--clear` takes for it.
pub trait Limit: Copy + PartialEq {
    fn field(self) -> &'static str;
    fn flag(self) -> &'static str;
    fn name(self) -> &'static str;
}

/// The changes `set-limits` makes to a record: the fields to set, with
/// their values, and the fields to clear.
#[derive(Debug)]
pub struct LimitChanges {
    set: Vec<(&'static str, Value)>,
    clear: Vec<&'static str>,
}

impl LimitChanges {
    /// The changes of one `set-limits` run, from each limit with the value
    /// its flag gave (`None` when the flag was left out), and the limits
    /// given to `--clear`. Refuses a flag and a `--clear` of the same limit.
    pub fn new<L: Limit>(
        given: &[(L, Option<Value>)],
        clear: &[L],
    ) -> Result<Self> {
        let is_set = |limit: L| {
            given
                .iter()
                .any(|(set, value)| *set == limit && value.is_some())
        };
        if let Some(limit) = clear
            .iter()
            .find(|limit| is_set(**limit))
        {
            bail!("{} and --clear {} both change the same limit; give one of them", limit.flag(), limit.name());
        }
        Ok(Self {
            set: given
                .iter()
                .filter_map(|(limit, value)| {
                    value
                        .clone()
                        .map(|value| (limit.field(), value))
                })
                .collect(),
            clear: clear
                .iter()
                .map(|limit| limit.field())
                .collect(),
        })
    }

    /// `before` with each `set` field given its value and each `clear` field
    /// removed, so Agent Stream stores no limit for it. A value equal to the
    /// stored one by [`same_value`], such as `100` for a stored `100.0`,
    /// keeps the stored one, and a `clear` field stored as `null` is kept
    /// as it is, so neither is counted as a change.
    fn applied_to(
        &self,
        before: &Value,
    ) -> Value {
        let mut after = before.clone();
        if let Some(fields) = after.as_object_mut() {
            for (field, value) in &self.set {
                if !same_value(Some(value), fields.get(*field)) {
                    fields.insert((*field).to_owned(), value.clone());
                }
            }
            for field in &self.clear {
                if present(fields.get(*field)).is_some() {
                    fields.remove(*field);
                }
            }
        }
        after
    }
}

/// `set-limits` without the printing: reads the record `id`, refuses a
/// deleted one, and saves it with `changes` applied through [`save_text`],
/// which gives the text to print. A failed save's error goes through
/// `explain`, with the record as it was read, which can add advice.
pub async fn save_limits(
    kind: Kind,
    client: &GatewayClient,
    id: &str,
    changes: &LimitChanges,
    dry_run: bool,
    output: Output,
    explain: impl FnOnce(anyhow::Error, &Value) -> anyhow::Error,
) -> Result<Option<String>> {
    let before = kind.read(client, id).await?;
    refuse_deleted(kind, &before, id)?;
    let after = changes.applied_to(&before);
    save_text(client, kind, id, &before, after, dry_run, Retry::RunAgain, output)
        .await
        .map_err(|error| explain(error, &before))
}

fn capitalised(noun: &str) -> String {
    let mut chars = noun.chars();
    chars
        .next()
        .map(|first| {
            first
                .to_uppercase()
                .chain(chars)
                .collect()
        })
        .unwrap_or_default()
}

/// The text of `field`, or "" when it is missing or not text.
pub fn text_field<'a>(
    value: &'a Value,
    field: &str,
) -> &'a str {
    value
        .get(field)
        .and_then(Value::as_str)
        .unwrap_or_default()
}

/// The records of a list answer, refused when Agent Stream did not answer
/// with a list.
pub fn listed(
    kind: Kind,
    answer: &Value,
) -> Result<&[Value]> {
    answer
        .as_array()
        .map(Vec::as_slice)
        .with_context(|| format!("Agent Stream did not answer with a list of {}s", kind.noun))
}

#[cfg(test)]
pub(super) mod tests {
    use std::sync::{Arc, Mutex};

    use reqwest::StatusCode;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    use super::unanswered_write;

    /// A local server that answers every GET with `read_answer`, and closes the
    /// connection on anything else without answering, as a write looks when it
    /// times out or its connection drops. Returns its base URL and the start
    /// line of each request.
    pub async fn answering_reads_dropping_writes(read_answer: &'static str) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener
            .local_addr()
            .expect("local addr");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorded = seen.clone();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = vec![0u8; 65536];
                let read = socket
                    .read(&mut buf)
                    .await
                    .unwrap_or(0);
                let start = String::from_utf8_lossy(&buf[..read])
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .to_owned();
                recorded
                    .lock()
                    .unwrap()
                    .push(start.clone());
                if start.starts_with("GET ") {
                    let response = format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{read_answer}",
                        read_answer.len()
                    );
                    let _ = socket
                        .write_all(response.as_bytes())
                        .await;
                    let _ = socket.shutdown().await;
                }
            }
        });
        (format!("http://{addr}"), seen)
    }

    #[test]
    fn a_save_overtaken_by_another_says_to_run_again_or_after_a_file_to_start_from_a_fresh_copy() {
        let team = super::Kind {
            path: "/v1/teams",
            noun: "team",
            short: "team",
            group: "teams",
            kept: &[],
            limits: &[],
            set_by_agent_stream: &[],
            get_prints_only_json: false,
            hidden_content: None,
        };
        assert_eq!(
            super::Retry::for_file(false).advice(team, "t-1"),
            "run the command again to apply the change to the team as it is now"
        );
        assert_eq!(
            super::Retry::for_file(true).advice(team, "t-1"),
            "get a fresh copy with `fabric agent-stream teams get t-1 --output json`, apply the change to it, and \
             update again"
        );
        let template = super::Kind {
            group: "prompts",
            get_prints_only_json: true,
            hidden_content: Some(super::Item::PromptTemplate),
            ..team
        };
        assert_eq!(template.fresh_copy_command("greeter"), "fabric agent-stream prompts get greeter --reveal");
    }

    #[test]
    fn an_answer_from_agent_stream_is_kept_and_no_answer_gets_the_advice() {
        let refused = crate::client::gateway_error(StatusCode::CONFLICT, b"already exists", &[]);
        let kept = format!("{:#}", unanswered_write(refused, || "check first".to_owned()));
        assert!(kept.contains("already exists") && !kept.contains("check first"), "{kept}");

        let dropped = unanswered_write(anyhow::anyhow!("operation timed out"), || "check first".to_owned());
        assert_eq!(format!("{dropped:#}"), "check first: operation timed out");

        for status in [StatusCode::BAD_GATEWAY, StatusCode::GATEWAY_TIMEOUT] {
            let proxy = crate::client::gateway_error(status, b"<html>Gateway Time-out</html>", &[]);
            let text = format!("{:#}", unanswered_write(proxy, || "check first".to_owned()));
            assert!(text.starts_with("check first: "), "{status}: {text}");
        }
        let server = crate::client::gateway_error(StatusCode::INTERNAL_SERVER_ERROR, b"store failed", &[]);
        let text = format!("{:#}", unanswered_write(server, || "check first".to_owned()));
        assert!(!text.contains("check first"), "{text}");
    }
}
