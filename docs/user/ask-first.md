# Let Tego ask you first

An agent can do some things freely, and others only after you say yes. You name them in its rules. When the agent tries
one, it waits, and you answer in another terminal or on the dashboard. No answer means no.

## Write it in the rules

Here the agent changes files in `out/` freely. A change in `live/`, or a connection to GitHub, waits for you.
Save this as `shop.yaml`:

```yaml
version: 0
name: shop
command: ["python3", "agent.py"]     # your agent's own start line
fs:
  write: ["./out/"]
  ask: ["./live/"]
net:
  ask: ["tcp://api.github.com:443"]
ask:
  timeout: 10m                       # no answer by then: refused
```

Then, in the project's folder:

```sh
mkdir -p out live            # both folders must be there
tego rules import shop.yaml
tego run shop
```

## Answer

At the first such step the agent waits. In another terminal, look at what is waiting:

```sh
tego ask
```

```text
r-9ea5d40b-0dnuekehga2fg-eft6ex q-ea2d1437499bd2537526518ec4a85e4b open write /home/you/shop/live/config.txt
answer one with: tego approve <ask_id>, or tego deny <ask_id>
```

The id is the part that starts with `q-`. Its first characters are enough; Tego prints the request it then answers:

```sh
tego approve q-ea2d1437      # yes, this once
tego deny q-ea2d1437         # no
```

`tego dashboard` shows the question at the top of every page, with **Allow once** and **Deny**. On a Linux desktop,
Tego also shows a notice when a question comes, if `notify-send` is installed.

After a no, the agent's program gets `Permission denied` and goes on. The agent cannot answer for you: inside a
session, `tego approve` is refused.

## Answer once and be done

Add `--always` to either answer, and Tego gives it again when the agent does the same thing to the same file or host:

```sh
tego approve q-ea2d1437 --always
```

It stands until the session ends. To keep such answers for the agent's next sessions too, say for how long in the
rules, from one minute (`1m`) to thirty days (`30d`):

```yaml
ask:
  timeout: 10m
  remember: 7d
```

While a session runs, `tego ask standing` lists the answers that stand and until when. `tego ask forget q-ea2d1437`
takes one back: the next time, you are asked again.

## What can wait

| The agent wants to | In the rules |
|---|---|
| change, make, rename or delete a file or folder | `fs.ask` |
| read a file, such as a key | `fs.ask_read` |
| connect to a host | `net.ask` |
| use a tool of an MCP server | [mcp-tools.md](mcp-tools.md) |

Starting a program never waits. Name the programs the agent may start in `exec.allow`; every other one is refused.

A read has a third answer: another file in place of the real one, such as a key you made up.

```sh
tego alternate q-ea2d1437 --file fake.txt
```

## Good to know

- Keep questions for the few steps that matter. A folder the agent works in all the time belongs in `fs.write`.
- Many editors and tools save a file in two steps, a new file and then a rename. In a folder that asks, you may get
  a question for each.
- A session that nobody watches waits until the time is up, again and again. `ask: {on_timeout: refuse_always}` refuses
  the same thing at once after the first time.
- `tego receipt` says how often you were asked, and the record holds every question with its answer.
- [local-approvals.md](local-approvals.md) is for an administrator who wants only root to answer.
