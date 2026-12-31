# fairmailer-cli-rs

Official fast native Rust CLI for the [FairMailer](https://fairmailer.com) transactional email API. See the [CLI documentation](https://fairmailer.com/docs/cli) for full reference.

Looking for the zero-dependency npm/Node.js edition instead? See [fairmailer/fairmailer-cli](https://github.com/fairmailer/fairmailer-cli).

## Install

```sh
# Install directly from GitHub with Cargo
cargo install --git https://github.com/fairmailer/fairmailer-cli-rs

# Or build from a local clone
git clone https://github.com/fairmailer/fairmailer-cli-rs
cd fairmailer-cli-rs
cargo build --release
# binary at ./target/release/fairmailer
```

## Quickstart

Save an API key profile (stored with `0600` permissions in `~/.config/fairmailer/config.json`) or export `FAIRMAILER_API_KEY`:

```sh
fairmailer auth login --api-key ce_test_... --verify
fairmailer whoami
```

Send your first email:

```sh
fairmailer send \
  --from "App <hello@yourdomain.com>" \
  --to "user@example.com" \
  --subject "Welcome" \
  --text "Hello from FairMailer Rust CLI" \
  --idempotency-key welcome-user-1 \
  --wait
```

Use `--local` to talk to a local FairMailer simulator (`http://127.0.0.1:8787` with `ce_test_local`):

```sh
fairmailer send --local --from hello@example.com --to dev@example.org --subject "Local test" --text "Hi" --wait
```

Check any domain's MX, SPF, and DMARC deliverability grade without an API key:

```sh
fairmailer dns check fairmailer.com
fairmailer status
```

## Commands

### Authentication & Profiles

- `fairmailer auth login [--api-key KEY | --api-key-stdin] [--origin URL | --local] [--profile NAME] [--verify]`
- `fairmailer auth status [--offline]`
- `fairmailer auth list`
- `fairmailer auth switch <profile>`
- `fairmailer auth logout [--profile NAME | --all]`
- `fairmailer whoami` — show active profile, key scope, and monthly quota

### Emails

- `fairmailer send` / `fairmailer emails send` — queue a transactional email (`--from`, `--to`, `--cc`, `--bcc`, `--reply-to`, `--subject`, `--text` / `--text-file`, `--html` / `--html-file`, `--template`, `--var k=v`, `--vars JSON`, `--tag k=v`, `--attach path[:mime]`, `--scheduled-at`, `--idempotency-key`, `--test`, `--wait`)
- `fairmailer emails send-batch <file.json|-> [--idempotency-key KEY]` — queue 1–100 emails
- `fairmailer emails list [--status S] [--to ADDR] [--tag K:V] [--after CURSOR] [--all]`
- `fairmailer emails get <email-id>`
- `fairmailer emails events <email-id>` — view delivery timeline and bounce diagnostics

### Templates

- `fairmailer templates list`
- `fairmailer templates get <template-id>`
- `fairmailer templates create --name NAME --subject SUBJ [--id SLUG] [--text T | --text-file F] [--html H | --html-file F]`
- `fairmailer templates update <template-id> [--name NAME] [--subject SUBJ] [--text T | --html H]`
- `fairmailer templates delete <template-id> [--yes]`

### Domains & Inbound

- `fairmailer domains list`
- `fairmailer domains get <domain>`
- `fairmailer domains add <domain> [--migration resend|sendgrid|mailgun]`
- `fairmailer domains verify <domain> [--watch]`
- `fairmailer domains delete <domain> [--yes]`
- `fairmailer domains receiving <domain> --enable | --disable`
- `fairmailer domains setup <setup-url-or-token> [--verify]` *(no API key needed)*
- `fairmailer inbox list [--after CURSOR] [--all]`
- `fairmailer inbox get <inbox-id> [--download message.eml]`

### Webhooks

- `fairmailer webhooks list`
- `fairmailer webhooks create <https-url>` *(prints signing secret once)*
- `fairmailer webhooks update <webhook-id> <https-url>`
- `fairmailer webhooks confirm <webhook-id>`
- `fairmailer webhooks delete <webhook-id> [--yes]`
- `fairmailer webhooks deliveries <webhook-id>`
- `fairmailer webhooks replay <webhook-id> <delivery-id>`
- `fairmailer webhooks verify --secret S --id ID --timestamp TS --signature HEX (--body JSON | --body-file PATH)`
- `fairmailer webhooks listen [--host 127.0.0.1] [--port 3456] [--secret SECRET]`

### Suppressions, Diagnostics & Shell Completion

- `fairmailer suppressions list`
- `fairmailer suppressions add <email> [--reason manual|bounced|complained]`
- `fairmailer suppressions remove <email> [--yes]`
- `fairmailer dns check <domain>` *(no API key needed)*
- `fairmailer usage`
- `fairmailer status` *(no API key needed)*
- `fairmailer completion <bash|zsh|fish>`

## Scripting & CI

Pass `--json` for structured JSON on stdout (and JSON errors on stderr), `--quiet` (`-q`) for IDs only, `--yes` (`-y`) to confirm destructive actions in non-interactive environments, and `--dry-run` to preview mutating calls.

Credential precedence: `--api-key` > `FAIRMAILER_API_KEY` > `EMAIL_KEY` > active profile in `~/.config/fairmailer/config.json` (`FAIRMAILER_CONFIG_DIR` overrides directory).

## Documentation

- [CLI Documentation](https://fairmailer.com/docs/cli)
- [API Keys Reference](https://fairmailer.com/docs/api/keys)
- [Domains API Reference](https://fairmailer.com/docs/api/domains)

## Transactional email API pricing

Each recipient counts toward the monthly allowance, including CC and BCC. Sends pause at the limit with **$0 automatic overage fees**. Live sending requires a verified domain and a live API key.

| API plan | Monthly price (USD) | Monthly recipients | Daily limit | Delivery logs |
| --- | ---: | ---: | --- | ---: |
| Free | $0 for 60 days from signup | 300 | 10/day | 1 day |
| Starter | $10 | 15,000 | No daily limit | 7 days |
| Growth | $39 | 120,000 | No daily limit | 14 days |
| Scale | $89 | 200,000 | Workspace limit | 30 days |
| Enterprise | [Contact us](mailto:contact@fairmailer.com) | Agreed with you | Workspace limit | 30 days |

[Compare API plans](https://fairmailer.com/email-api#pricing) or [estimate costs for a traffic spike](https://fairmailer.com/tools/email-cost-calculator). [Salesforce pricing](https://fairmailer.com/pricing) is per org.

## Scope & Compliance

- **Transactional email only:** Built for sign-in codes, receipts, password resets, and account updates — not bulk marketing blasts or cold outreach.
- **Honest compliance boundary:** FairMailer does **not** hold HIPAA BAA, PCI DSS, FINRA 4511 WORM, or SOC 2 Type II certifications today. **HECVAT 4.1.6 available on request** (contact@fairmailer.com).

## Related FairMailer Repositories & Tools

- [fairmailer/fairmailer-node](https://github.com/fairmailer/fairmailer-node) — Official Node.js & TypeScript SDK (`npm install fairmailer`) · [Docs](https://fairmailer.com/docs/sdk/node)
- [fairmailer/fairmailer-python](https://github.com/fairmailer/fairmailer-python) — Official Python SDK (`pip install fairmailer`) · [Docs](https://fairmailer.com/docs/sdk/python)
- [fairmailer/fairmailer-cli](https://github.com/fairmailer/fairmailer-cli) — Official zero-dependency Node.js CLI (`npm install -g fairmailer-cli`) · [Docs](https://fairmailer.com/docs/cli)
- [fairmailer/fairmailer-cli-rs](https://github.com/fairmailer/fairmailer-cli-rs) — Official fast native Rust CLI (`cargo install --git https://github.com/fairmailer/fairmailer-cli-rs`) · [Docs](https://fairmailer.com/docs/cli)
- [fairmailer/fairmailer-mcp](https://github.com/fairmailer/fairmailer-mcp) — Official MCP server (`npx fairmailer-mcp`) · [Docs](https://fairmailer.com/integrations/mcp)
- [fairmailer/fairmailer-smtp](https://github.com/fairmailer/fairmailer-smtp) — Local SMTP-to-HTTP relay bridge (`npx fairmailer-smtp`) · [Docs](https://fairmailer.com/docs/smtp)
- [fairmailer/fairmailer-ai-agents](https://github.com/fairmailer/fairmailer-ai-agents) — Plugins for Claude Code, Codex, and Gemini CLI + multi-language examples · [MCP Guide](https://fairmailer.com/integrations/mcp)
- [fairmailer/fairmailer-salesforce](https://github.com/fairmailer/fairmailer-salesforce) — MIT-licensed Salesforce 2GP Unlocked Package (v1.7 installer `04tgK000000mj7hQAA`, flat per-org plans)
- Free no-signup tools: [DNS / SPF / DMARC Checker](https://fairmailer.com/tools/dns-check) · [Salesforce SPF Generator](https://fairmailer.com/tools/spf-generator) · [Email Cost Calculator](https://fairmailer.com/tools/email-cost-calculator) · [Docs](https://fairmailer.com/docs) · [Quote PDF Guide](https://fairmailer.com/integrations/salesforce/send-quote-pdf) · [MassMailer Comparison](https://fairmailer.com/compare/massmailer) · [AI Reference (`llms-full.txt`)](https://fairmailer.com/llms-full.txt) · [Atom Feed](https://fairmailer.com/feed.xml)
- Part of [Solutions for CRM](https://solutionsforcrm.com/fairmailer)

## License

MIT. See [LICENSE](LICENSE).
