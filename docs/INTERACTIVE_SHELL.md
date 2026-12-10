# Interactive shell

The interactive shell runs Agent Gateway or Agent Stream commands without retyping the `fabric agent-gateway` or `fabric agent-stream` prefix.

## On this page

| Topic | What it covers |
| --- | --- |
| [Open the shell](#open-the-shell) | Starting and leaving the shell |
| [Set defaults for the session](#set-defaults-for-the-session) | Using one connection or output format for every command |
| [Keys and editing](#keys-and-editing) | History, quoting, and keyboard shortcuts |
| [Agent Stream](#agent-stream) | The same shell for `fabric agent-stream` commands |

## Open the shell

```text
$ fabric agent-gateway shell
Fabric Agent Gateway interactive shell. Type `help` for commands; `exit` or `quit` to leave.
fabric agent-gateway> surfaces list
fabric agent-gateway> surfaces create --name "Sales Agent" --description "Routes sales traffic"
fabric agent-gateway> help
fabric agent-gateway> exit
```

Good to know:

- Type commands without the `fabric agent-gateway` prefix. They use the same parser and options as one-shot commands. A failed command prints its error, and the shell keeps running.
- Type `help` to list commands, and `exit` or `quit` to leave.
- `fabric agent-gateway` with no command prints its help on standard error and exits 2. With `FABRIC_HOST` or `FABRIC_TOKEN` set, it prints an error that lists the commands instead. Either way, it doesn't open the shell.

## Set defaults for the session

Global options given when you start the shell become defaults for every command in it:

```sh
fabric agent-gateway --connection production --output json shell
```

You can still override a default on a single command.

## Keys and editing

| Key or feature | What it does |
| --- | --- |
| Quotes | Group an argument that contains spaces, such as `--name "Sales Agent"` |
| History | Recalls commands from the current session |
| Ctrl-C | Cancels the current line |
| Ctrl-D | Exits the shell |

## Agent Stream

Agent Stream has the same shell, for commands without the `fabric agent-stream` prefix. It comes with the default build, and a `--no-default-features` build has no `fabric agent-stream`:

```text
$ fabric agent-stream --output json shell
Fabric Agent Stream interactive shell. Type `help` for commands; `exit` or `quit` to leave.
fabric agent-stream> connections list
fabric agent-stream> connections list --output table
fabric agent-stream> policies get block-pii
fabric agent-stream> quit
```

It works like the Agent Gateway shell above: global options given at the start become defaults, a single command can override them, and a failed command prints its error while the shell keeps running. With `--output json` the error is one JSON object on standard error, as described in [Standard error](SCRIPTING_AND_OUTPUT.md#standard-error).

Good to know:

- `exit`, `quit`, or Ctrl-D leaves the shell. Ctrl-C clears the current line.
- History lasts for the session only, and skips any line that types a value for `--token`, `--pat`, `--value`, or `--password`.
- `fabric agent-stream` with no command prints its help on standard error and exits 2. With `FABRIC_HOST` or `FABRIC_TOKEN` set, it prints an error that lists the commands instead. Either way, it doesn't open the shell.

## Related

- [Authentication](AUTHENTICATION.md): saved connections
- [Scripting and output](SCRIPTING_AND_OUTPUT.md): output formats
- [Agent Stream quickstart](agent-stream/QUICKSTART.md): the first Agent Stream commands to try in the shell
