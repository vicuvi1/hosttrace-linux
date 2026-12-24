# What hosttrace cannot tell you

**A compromised server can lie.** The collector asks the server about itself. An attacker with root can change the answers. A result of "no signs found" means just that. It does not prove that the server is clean.

## It cannot see

| Blind spot | Why | What to do instead |
|---|---|---|
| Kernel rootkits | They can hide files, processes and connections from every command the collector runs. It compares two ways of listing processes, which catches only simple hiding | Take a disk image and examine it on another machine, take a memory image |
| Changed system tools or shell | The collector uses the server's own `bash`, `find` and `sha256sum` | Run it from a trusted, read-only copy of these tools, or examine a disk image |
| Attacks that lived only in memory and ended | They leave no file, and the process is gone | Memory capture while it runs, security software that records events |
| Wiped logs | A deleted log is only noticed if a clean snapshot or a second source still has the entries | Send logs to another server |
| A stolen key used from the owner's usual address | It looks exactly like the owner | Ask the owner, use hardware keys |
| What a program did | The process list shows that it runs, not what it did | Memory image, network capture |
| What was copied away | Only traces such as a leftover archive or a command in the history | Firewall and flow logs |
| Containers, databases, cloud accounts | Not read at all | Their own logs |

## It depends on a clean snapshot

The comparison is only as good as the snapshot. If the server was already compromised when the snapshot was taken, that attacker counts as normal. Without a snapshot the tool still works, but recent changes get low confidence.

## Its explanations can be wrong

A finding gets a lower severity when a package or a known administrator explains it. An attacker who uses a known administrator's account from a known address therefore gets lower severities too. These findings are still listed, just not as alerts.

## Where it was tested

- Full scenarios: Ubuntu 24.04 only, in containers and in one kind of virtual machine.
- "Changes nothing, takes no secrets" test: Ubuntu 24.04, Debian 12 and Rocky Linux 9.
- Not tested: other distributions, BusyBox systems such as Alpine, SELinux, real servers with large logs, real attacks.
- **LD_PRELOAD hijacking was never tested in the lab.** The rule for it is only covered by unit tests with made-up input.

## Secrets

Known patterns of passwords and tokens are masked, but masking can miss some. See [COLLECTOR.md](COLLECTOR.md). Treat every archive as confidential.
