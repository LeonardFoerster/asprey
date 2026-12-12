# Asprey documentation

| Guide | Read it for |
| --- | --- |
| [usage.md](usage.md) | Flags, enforcement, policy file, targeting an agent, logs, status line |
| [architecture.md](architecture.md) | Design, kernel versus userspace, process tree, enforcement, event flow, trade-offs |
| [events-and-detection.md](events-and-detection.md) | Probes, captured fields, detection rules, gaps |
| [development.md](development.md) | Build, tests, layout, how to extend |
| [../AGENT.md](../AGENT.md) | Contract for AI agents changing the tree |
| [../TODO.md](../TODO.md) | Open task cards for one agent session |
| [rework_config.md](rework_config.md) | Planned boot-file rework. Not current behavior |

The root [README](../README.md) is the short overview and quick start. These guides describe the tree as it is. [rework_config.md](rework_config.md) is the plan that added component rules and the deny hooks; the guides are the source of truth for what landed. They do not describe a policy language, a UI, or non-Linux targets. `deny` fails the call from a BPF LSM hook. `kill` is the userspace `SIGKILL`.
