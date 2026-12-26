# Start your agent with Tego

Type `tego` in front of the command you already use, in your project's folder:

```sh
cd my-project
tego claude
```

`tego codex` and `tego pi` start Codex and Pi. No agent yet, or another program? Type `tego setup`.

**On a Mac,** type `tego setup` first: Tego works in a small Linux of its own, and this command copies your project's
folder in. After that, `tego claude` starts in the project you set up last, whatever folder of the Mac you are in.
`tego copy` brings the work back.

**On Windows,** type `tego setup` first too. Your project has to be in Tego's Linux: in File Explorer, paste
`\\wsl$\tego\home\tego` in the address bar and drop the folder there. After that, `tego claude` starts in the project you
set up last, whatever folder of Windows you are in.

## The first time in a folder

Tego shows one screen: what the agent may do here.

```text
  Claude Code in ~/shop, under these rules:

    Changes files in      ~/shop
    Never reads           your saved logins and keys, and this project's .env files
    Reaches               Claude's API, the npm registry,
                          servers it starts on this computer
    Login                 saved on this computer

  Enter starts it · c changes something · Ctrl-C stops
```

Nothing is written before you press Enter. With no login yet, you sign in after Enter, once per computer.

What it never reads is [a list of known places](presets.md#no-secrets). A key you keep anywhere else, such as in another
project, stays readable. And what the agent can read it can also send to the hosts it reaches, a package registry
included; [how to give it none](presets.md#the-rules-tego-setup-offers).

After that, `tego claude` in this folder starts at once. Every word after `claude` goes to Claude Code:
`tego claude --resume`.

## Change something

Press `c` on the screen:

| Choice | What you can pick |
|---|---|
| **Project** | This folder, your own project, or Tego's test project, whose test dependency tries to steal a fake secret. On a Mac, also a folder on the Mac: it is copied into Tego's Linux, and later changes do not follow. |
| **Rules** | **Base development** (recommended), **Read-only review**, **Choose each rule**, **Use saved rules** or **Use my own rules file**. [What each allows](presets.md#the-rules-tego-setup-offers). |
| **Login** | Another account, or a key. |
| **Agent** | Claude Code, Codex, Pi, any other command, or the demonstration agent: Tego's own script, no account needed. |
| **Don't start now** | Keeps the rules for later. |

## `tego setup`

The same screen, for a first agent or one more. It asks which agent and which project when it cannot tell, offers to
install an agent that is missing, and starts the dashboard (a page in your browser). When unsure, take the choice marked
`(recommended)`. On a Mac or Windows, type it there, not inside Tego's Linux.

A second agent in the same folder gets rules of its own, such as `shop-codex`. The first one stays as it is.

## Something was refused

When the rules refused an address, the end of the session names the command that allows it next time:

```sh
tego allow example.com
```

It shows the line it adds and asks once. For every other change, `tego rules edit shop` opens the rules and checks your
edit before it saves it. On a Mac, type it inside Tego's Linux: `tego shell`.

## Your login

A login you make here is saved on this computer, readable only by you and by no agent Tego runs. To use another one, type
`tego setup`, press `c` and choose Login. To remove it, delete its line in the file named when it was saved
(`~/.config/tego/agent.env`). To leave it unsaved, start with `TEGO_SAVE_LOGIN=0`; Codex keeps its login all the same.

## Codex: a ChatGPT plan or an API key

Codex gets a login of its own, not the one in your `~/.codex`:

- **ChatGPT plan:** Tego runs `codex login`. Open the link in a browser on this computer and sign in. Over SSH or
  with no screen, open the link on any device and type the code. That needs "device code login", which you turn on in
  ChatGPT's security settings.
- **OpenAI API key:** at its first start, choose "Provide your own API key" and paste it.

To sign out (the session at OpenAI does not end):

```sh
rm ~/.local/share/tego/codex-chatgpt/auth.json
```

For an API key the folder is `codex-api-key`. [More](setup-details.md#codex-login-folders).

## Bring your own rules

```sh
tego rules import <file | https link>
tego run <name>
```

Import saves a copy, and `tego run <name>` reads that copy. Tego asks before it replaces saved rules of the same name.
The old rules are kept beside the new ones as `<name>.yaml.bak`, and `tego rules undo` can give them back once a session
here has run that rules file. [Details](setup-details.md#bring-your-own-rules).

## In a script

`TEGO_YES=1 tego claude -p "..."` takes the rules of the first screen without a question and says so. It installs
nothing and signs nobody in.

## When it stops

| What you see | What to do |
|---|---|
| `there are no rules for <agent> in <folder> yet` | Type `tego claude` in a terminal once. |
| `<program> isn't installed. Install it, then run tego setup again.` | Install your program. |
| `Install <agent> with this line, then run tego setup again:` | Type the line shown. |
| `<agent>'s sign-in ended without a login. Tego asks again.` | Try again, or log in another way. |
| `This machine can't run supervised agents yet. tego machine check shows why.` | Run `tego machine check`. `boot a kernel >= 5.19` means your Linux is too old. |
| `Tego can't supervise agents started from this shell.` | Common over SSH. Type the command after `Open one where it can`, then try again. |
| `no user manager runs for you; with sudo, start one that needs no login:` (from `tego machine check`) | Ask an administrator to run the `sudo loginctl enable-linger` line it prints. |

For an account with no login of its own, see [service accounts](setup-details.md#a-user-with-no-user-manager-a-service-account).

## Next

[setup-details.md](setup-details.md): scripts, SSH, service accounts and WSL. [commands.md](commands.md): all commands.
On NixOS: [Tego on NixOS](nixos.md).
