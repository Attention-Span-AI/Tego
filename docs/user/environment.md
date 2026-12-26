# Which of your variables the agent gets

An agent under Tego starts with the variables of the shell you start it from, filtered by the contract's `env:` section.
This page says what each form passes and how to pass a variable the agent needs.

## No env.pass: everything but credentials

A contract with no `env.pass` passes every variable of your shell except those that look like credentials:

- a name that ends in `_TOKEN`, `_ACCESSTOKEN`, `_AUTHTOKEN`, `_SECRET`, `_KEY`, `_APIKEY`, `_PASSWORD`, `_PASSWD`,
  `_PASS`, `_PWD`, `_PASSPHRASE`, `_PAT`, `_JWT`, `_CREDENTIAL`, `_CREDENTIALS` or `_CONNECTION_STRING` (case ignored,
  after a part of its own, so .NET's `Database__Password` counts; `_PUBLIC_KEY` is not a credential); a name that
  starts with `AWS_BEARER_TOKEN_`, `TF_TOKEN_`, `POETRY_PYPI_TOKEN_`, `OP_SESSION_` or `ConnectionStrings__`; a
  camelCase name that ends in `Password`, `Secret`, `Token` or `SigningKey` and the like, as Gradle's
  `ORG_GRADLE_PROJECT_signingPassword`; and a few names such as `PGPASSWORD`, `MYSQL_PWD`, `SECRET_KEY_BASE`,
  `DOCKER_AUTH_CONFIG`, `COMPOSER_AUTH`, `ANTHROPIC_CUSTOM_HEADERS` and `OTEL_EXPORTER_OTLP_HEADERS`. So
  `GITHUB_TOKEN`, `AWS_SECRET_ACCESS_KEY`, `AWS_BEARER_TOKEN_BEDROCK`, `ANTHROPIC_API_KEY`, `CLAUDE_CODE_OAUTH_TOKEN`
  and `OPENAI_API_KEY` are left out, and `KEYBOARD_LAYOUT` or `TOKENIZERS_PARALLELISM` are not;
- a value that is, as a whole, a known token (a GitHub, GitLab, npm, Hugging Face, OpenAI or Anthropic key, an AWS key
  id, a JSON Web Token and others), a private key block, a URL with a password in it (`redis://:password@host` too),
  or a Slack webhook URL.

`tego rules check` and `tego run` name the variables a run will leave out, never their values:

```
warning: agent.yaml:1:1: 2 variable(s) of yours look like credentials and are not passed to the agent: ANTHROPIC_API_KEY, GITHUB_TOKEN [secret-env]
  fix: name in env.keep each one the agent needs (its model key, for example)
```

## Pass a variable the agent needs

Name it in `env.keep`. The agent gets it from your shell, and every other credential stays out:

```yaml
env:
  keep: [ANTHROPIC_API_KEY]
```

Claude Code needs `ANTHROPIC_API_KEY`, or `CLAUDE_CODE_OAUTH_TOKEN` for a subscription sign-in (`claude setup-token`).
`codex exec` needs `CODEX_API_KEY`, and Codex with an API key `OPENAI_API_KEY`. Pi needs the variable of its model's
provider: `ANTHROPIC_API_KEY` or `ANTHROPIC_OAUTH_TOKEN`, `OPENAI_API_KEY`, or another ([pi.md](pi.md)). A tool the agent
runs may need one too: `gh` reads `GH_TOKEN`. When the contract has no `env.pass`, `tego setup`, `tego rules create` and
the dashboard's New contract write the sign-in variables of Claude Code, Codex or Pi (for Pi, Anthropic's two and
OpenAI's) into `env.keep` for you, whether you chose the agent by name or by its command (`--command "claude -p ..."`),
and `tego rules learn` does the same for a run whose command was one of them. One exception: the rules `tego setup`
writes for Codex name no variable, since its full-screen program reads its login from its own folder ([setup.md](setup.md#codex-a-chatgpt-plan-or-an-api-key)). Another program gets no `env.keep`: name what it needs yourself.

Claude Code signed in some other way needs its own names kept:

- **Amazon Bedrock** (`CLAUDE_CODE_USE_BEDROCK=1`): with an access key, keep `AWS_ACCESS_KEY_ID`,
  `AWS_SECRET_ACCESS_KEY` and, for temporary keys, `AWS_SESSION_TOKEN`, all of them together: `AWS_ACCESS_KEY_ID` is
  left out for its value, and a key id without its secret does not sign in. With a Bedrock API key, keep
  `AWS_BEARER_TOKEN_BEDROCK`. A profile is a file, and `~/.aws` is on the built-in `deny_read` list.
- **Google Vertex AI** (`CLAUDE_CODE_USE_VERTEX=1`): keep `GOOGLE_APPLICATION_CREDENTIALS` when it names a service
  account file. That file, and the `gcloud` sign-in under `~/.config/gcloud`, must also be readable: `~/.config/gcloud`
  is on the built-in `deny_read` list.
- **A gateway or proxy for the model** (`ANTHROPIC_BASE_URL`): keep `ANTHROPIC_AUTH_TOKEN`, and
  `ANTHROPIC_CUSTOM_HEADERS` when the gateway reads its credential from a header.

```yaml
env:
  keep: [AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN]
```

`env.keep` adds up across the files a contract extends, as `env.pass` does. A name in `env.deny` is removed even if
`env.keep` names it.

### Tool servers (MCP) the agent starts

A tool server the agent starts (an MCP server in `.mcp.json` or the agent's settings) is one of the agent's own
programs: it gets the agent's environment, no more. A server that reads a token from a variable
(`GITHUB_PERSONAL_ACCESS_TOKEN`, `PGPASSWORD`) gets it only when `env.keep` names it, and then the agent holds the
token too: there is no keep for one server alone.

### Contracts written before this filter

A contract with no `env.pass` that an older `tego setup` or `tego rules create` wrote, or one you wrote yourself, is
read the new way after an upgrade: its run leaves out the agent's key until `env.keep` names it. `tego run` says which
names it leaves out (the `secret-env` line), and a saved sign-in that the run would leave out is named on its own line.
Add those names to `env.keep`.

## env.pass: only the names you list

A contract with `env.pass` passes exactly the names it lists, and those in `env.keep`, whatever they look like. Nothing
else from your shell reaches the agent. `tego/no-secrets` is such a list: add the agent's key to your own `env.pass` or
`env.keep`.

## An application with its own settings file

An application gets its settings under a contract in one of three ways: from your shell through `env.pass` or
`env.keep`, from values written in the contract under `env.set`, or from a file it is allowed to read. `env.set` is for
values that are no secret, since the contract is a file the agent can read:

```yaml
env:
  set: { APP_ENV: "test", LOG_LEVEL: "info" }
```

Tego refuses `.env` and `.env.<name>` files from the start, in the folder you start the run in and in the contract's
folder. Templates are not refused: `.env.example`, `.env.sample`, `.env.template` and `.env.dist`, and the same four
endings after a name, as in `.env.lambda.example` (lower case after `.env.`). Do not keep a secret under a template's
name.

A program that loads a refused one as it starts stops with "permission denied". Python's `load_dotenv()` does this, and
smolagents 1.26.0 and CrewAI 1.15.48 load `.env` when they are imported (tested in December 2026). When the agent ends
with an error and such a file is in its folder, the lines after the run name the file.

There are two ways on.

**Keep the file out of the agent's folder.** Move it out of the project, export its values in the shell you start the run
from, and name them in the contract:

```yaml
env:
  pass: ["PATH", "HOME", "OPENAI_API_KEY"]
```

The agent gets those variables and no others, and `load_dotenv()` finds no file to load.

**Allow the one file by name.** Name it under `fs.write`, in the contract file itself:

```yaml
fs:
  write: ["./out/", "./.env"]
```

The agent can then read the file **and change it**, and it can send what it reads to any host your rules allow. The file
must exist when the run starts, and `tego rules check` warns that it left the list. An entry in a profile you extend does
not do this.

## What the run records

The run's first record line says which filter applied (`env_filter`: `pass`, `credentials` or `whole`) and names the
variables it left out (`env_dropped`), names only. `tego receipt` counts them.

A variable the run leaves out is still in your shell. The agent does not get it from there: its read of another
process's environment (`/proc/<pid>/environ` of the program that started `tego run`, of `tego run` itself, or of
another program of yours outside the run) is refused at tier landlock, and at tiers cgroup and bpflsm, which need
root. A run that only records (`tego watch` without `--boundary`) refuses nothing.

## What this does not cover

- A credential in a shape Tego does not know, under an ordinary name, still passes. Name it in `env.deny` to remove it.
- A proxy variable (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`) passes even when its URL holds a password: the run reaches
  the network through it. Behind a company proxy that password is often your own account's, and the agent can read it.
  Other proxy variables (`npm_config_https_proxy`) are left out when their URL holds a password.
- A key in the agent's own settings file (Claude Code's `settings.json` `env` block or its `apiKeyHelper`) is a file,
  not your shell's environment: the agent reads it whatever `env:` says.
- A variable that names a credential file (`GOOGLE_APPLICATION_CREDENTIALS`) is left out by its name; the file itself
  is refused only when the built-in `deny_read` list or your `fs.deny_read` names it.
- A shell the agent starts reads your startup files (`~/.bashrc`, `~/.profile`) again, and a token they export is back
  in that shell. Keep tokens out of those files, or add the files to `fs.deny_read`.
- A contract Tego writes itself for `tego watch` without `--boundary` passes every variable: it only records.
