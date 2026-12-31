use anyhow::{Result, bail};

const TOP_COMMANDS: &[&str] = &[
    "auth",
    "send",
    "emails",
    "contacts",
    "templates",
    "domains",
    "inbox",
    "webhooks",
    "suppressions",
    "dns",
    "usage",
    "status",
    "whoami",
    "completion",
];

const SUBCOMMANDS: &[(&str, &[&str])] = &[
    ("auth", &["login", "status", "list", "switch", "logout"]),
    ("emails", &["send", "send-batch", "list", "get", "events"]),
    ("contacts", &["import"]),
    ("templates", &["list", "get", "create", "update", "delete"]),
    (
        "domains",
        &[
            "list",
            "get",
            "add",
            "verify",
            "delete",
            "receiving",
            "setup",
        ],
    ),
    ("inbox", &["list", "get"]),
    (
        "webhooks",
        &[
            "list",
            "create",
            "update",
            "confirm",
            "delete",
            "deliveries",
            "replay",
            "verify",
            "listen",
        ],
    ),
    ("suppressions", &["list", "add", "remove"]),
    ("dns", &["check"]),
    ("completion", &["bash", "zsh", "fish"]),
];

pub fn render_completion(shell: &str) -> Result<String> {
    match shell {
        "bash" => {
            let cases: String = SUBCOMMANDS
                .iter()
                .map(|(k, subs)| {
                    format!(
                        "    {k}) COMPREPLY=( $(compgen -W \"{}\" -- \"${{cur}}\") ) ;;",
                        subs.join(" ")
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            Ok(format!(
                "# fairmailer bash completion\n_fairmailer_completions() {{\n  local cur cmd\n  COMPREPLY=()\n  cur=\"${{COMP_WORDS[COMP_CWORD]}}\"\n  cmd=\"${{COMP_WORDS[1]}}\"\n  if [[ ${{COMP_CWORD}} -eq 1 ]]; then\n    COMPREPLY=( $(compgen -W \"{}\" -- \"${{cur}}\") )\n    return 0\n  fi\n  case \"${{cmd}}\" in\n{cases}\n  esac\n}}\ncomplete -F _fairmailer_completions fairmailer\n",
                TOP_COMMANDS.join(" ")
            ))
        }
        "zsh" => {
            let top_entries: String = TOP_COMMANDS
                .iter()
                .map(|c| format!("    '{c}'"))
                .collect::<Vec<_>>()
                .join("\n");
            let cases: String = SUBCOMMANDS
                .iter()
                .map(|(k, subs)| format!("    {k}) compadd {} ;;", subs.join(" ")))
                .collect::<Vec<_>>()
                .join("\n");
            Ok(format!(
                "#compdef fairmailer\n_fairmailer() {{\n  local -a top\n  top=(\n{top_entries}\n  )\n  if (( CURRENT == 2 )); then\n    _describe 'command' top\n    return\n  fi\n  case \"$words[2]\" in\n{cases}\n  esac\n}}\n_fairmailer \"$@\"\n"
            ))
        }
        "fish" => {
            let mut lines = vec!["# fairmailer fish completion".to_owned()];
            for cmd in TOP_COMMANDS {
                lines.push(format!(
                    "complete -c fairmailer -f -n \"__fish_use_subcommand\" -a \"{cmd}\""
                ));
            }
            for (cmd, subs) in SUBCOMMANDS {
                for sub in *subs {
                    lines.push(format!(
                        "complete -c fairmailer -f -n \"__fish_seen_subcommand_from {cmd}\" -a \"{sub}\""
                    ));
                }
            }
            Ok(lines.join("\n") + "\n")
        }
        _ => bail!("Unsupported shell \"{shell}\". Choose bash, zsh, or fish."),
    }
}
