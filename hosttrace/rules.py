"""The detections. Each function looks at one kind of trace and returns findings.

House rules:
  * describe the technique, not one lab scenario
  * say why the severity was chosen, in words
  * always offer an innocent explanation and a next check
  * an ordinary explanation lowers a finding but never hides it
"""
from __future__ import annotations

import re
from collections import defaultdict

from .context import SHELLS, TEMP, Context, is_hidden, signs
from .model import CONFIDENCES, SEVERITIES, Evidence, Finding

RULES = []


def rule(rid):
    def wrap(fn):
        RULES.append((rid, fn))
        return fn
    return wrap


def softened(ctx: Context, f: Finding, names: list[str], path: str = "") -> Finding:
    """Lower a finding when a package or a known administrator accounts for it."""
    pkg = ctx.by_package(path, f.ts) if path else ""
    admin = None if pkg else ctx.by_admin(names, f.ts)
    if pkg:
        f.severity = "info"
        f.why.append("The file belongs to a package that was installed at that moment")
        f.evidence.append(Evidence("dpkg.log", pkg, f.ts))
    elif admin:
        f.severity = SEVERITIES[min(SEVERITIES.index(f.severity), SEVERITIES.index("low"))] if f.severity != "critical" else "medium"
        f.why.append("An administrator, logged in from an address already in use before the clean snapshot, ran a command that names it")
        f.evidence.append(admin)
    return f


def lines(source, items, ts=None, limit=12):
    out = [Evidence(source, t, ts) for t in items[:limit]]
    if len(items) > limit:
        out.append(Evidence(source, f"… and {len(items) - limit} more lines"))
    return out


# ---- getting in ----------------------------------------------------------

GUESS_WINDOW, GUESS_COUNT = 600, 10


@rule("ACCESS-01")
def password_guessing(ctx):
    by_ip = defaultdict(list)
    for e in ctx.failed:
        by_ip[e.ip].append(e)
    for ip, evs in by_ip.items():
        best, lo, total = 0, 0, 0
        for hi, e in enumerate(evs):
            total += e.data["count"]
            while e.ts - evs[lo].ts > GUESS_WINDOW:
                total -= evs[lo].data["count"]
                lo += 1
            best = max(best, total)
        if best < GUESS_COUNT:
            continue
        users = sorted({e.user for e in evs})
        n = sum(e.data["count"] for e in evs)
        yield Finding("ACCESS-01", f"Password guessing over SSH from {ip}", ["T1110.001"], "low", "high",
                      [f"{n} failed logins for {len(users)} account name(s), up to {best} within {GUESS_WINDOW // 60} minutes",
                       "Low on its own: every server on the internet sees this. It matters if a guess worked"],
                      [Evidence(evs[0].source, evs[0].raw, evs[0].ts), Evidence(evs[-1].source, evs[-1].raw, evs[-1].ts),
                       Evidence("summary", "Accounts tried: " + ", ".join(users[:15]))],
                      "A script or monitoring job with an old password also fails again and again, usually for one account and from an internal address.",
                      f"Look for a successful login: grep 'Accepted' /var/log/auth.log* | grep '{ip}'", evs[0].ts, "sshd", ip)


@rule("ACCESS-02")
def login_after_guessing(ctx):
    done = set()
    for e in ctx.logins:
        before = [f for f in ctx.failed if f.ip == e.ip and 0 <= e.ts - f.ts <= 86400]
        n, names = sum(f.data["count"] for f in before), {f.user for f in before}
        if n < 5 or (e.ip, e.user) in done:
            continue
        done.add((e.ip, e.user))
        known = e.ip in ctx.known_ips
        strong = n >= GUESS_COUNT or len(names) > 2
        f = Finding("ACCESS-02", f"Login as {e.user} succeeded after {n} failures from {e.ip}", ["T1110.001", "T1078"],
                    "medium" if known else "critical" if strong else "high", "high" if strong and not known else "medium",
                    [f"{n} failures for {len(names)} account name(s) from this address came first",
                     f"Login method: {e.data['method']}"],
                    [Evidence(before[-1].source, before[-1].raw, before[-1].ts), Evidence(e.source, e.raw, e.ts)],
                    "Someone forgot their password and then remembered it. That gives a few failures for one account, not many accounts.",
                    f"Ask {e.user} whether this was them. List what the session did: ausearch -ua {e.user}, or the shell history and sudo log.",
                    e.ts, e.user, e.ip)
        if known:
            f.why.append("The address had logged in before the clean snapshot, so this is weaker")
        yield f


@rule("ACCESS-03")
def first_seen_source(ctx):
    if not ctx.c:
        return
    seen = set()
    for e in ctx.logins:
        if e.ip in ctx.known_ips or e.ts <= ctx.clean_at or (e.ip, e.user) in seen:
            continue
        seen.add((e.ip, e.user))
        key = next((k for k in ctx.s.keys if e.data.get("key") == k.fingerprint), None)
        ev = [Evidence(e.source, e.raw, e.ts)]
        if key:
            ev.append(Evidence(key.path, f"Key used: {key.fingerprint} ({key.comment or 'no comment'}), line {key.line}"))
        yield Finding("ACCESS-03", f"First login as {e.user} from {e.ip}", ["T1078", "T1021.004"], "low", "low",
                      ["This address never logged in before the clean snapshot", "On its own that is normal: people travel and change networks"],
                      ev, "An administrator working from home, a new office line or a new automation host.",
                      f"Ask {e.user}. Check who owns the address, and whether the session changed anything.", e.ts, e.user, e.ip)


# ---- accounts and rights ---------------------------------------------------

@rule("ACCOUNT-01")
def new_keys(ctx):
    old = {(k.path, k.sha256) for k in ctx.c.keys} if ctx.c else set()
    fresh = [k for k in ctx.s.keys if (k.path, k.sha256) not in old and (ctx.c or k.ctime >= ctx.clean_at)]
    places = defaultdict(set)
    for k in fresh:
        places[k.sha256].add(k.path)
    for k in fresh:
        user = next((n for n, u in ctx.s.users.items() if u["home"] != "/" and k.path.startswith(u["home"].rstrip("/") + "/")), k.owner)
        f = Finding("ACCOUNT-01", f"New SSH key can log in as {user}", ["T1098.004"], "medium", "medium" if ctx.c else "low",
                    ["The key is not in the clean snapshot" if ctx.c else "The file changed recently, and there is no clean snapshot to compare with"],
                    [Evidence(k.path, f"line {k.line}: {k.type} {k.fingerprint} {k.comment}" + (f"  options: {k.options}" if k.options else ""), k.ctime)],
                    "A new colleague, a new laptop, or a deployment tool that manages keys.",
                    f"Ask the owner of {user} whether they know the key \"{k.comment}\". Search other servers for {k.fingerprint}.",
                    k.ctime, k.path)
        if user == "root" or ctx.s.users.get(user, {}).get("uid") == "0":
            f.raise_to("high", None, "It gives direct root access")
        if user in ctx.s.users and re.search(r"(nologin|false)$", ctx.s.users[user]["shell"]):
            f.raise_to("high", None, "The account is a service account that should not log in")
        if len(places[k.sha256]) > 1:
            f.raise_to("high", "high", f"The same new key was added to {len(places[k.sha256])} accounts")
        used = [e for e in ctx.logins if e.data.get("key") == k.fingerprint and e.ts >= k.mtime - 1]
        if used:
            f.evidence.append(Evidence(used[0].source, used[0].raw, used[0].ts))
            f.why.append(f"It was used to log in as {used[0].user} from {used[0].ip}")
        yield softened(ctx, f, [k.path])


@rule("ACCOUNT-02")
def accounts(ctx):
    old = ctx.c.users if ctx.c else {}
    for name, u in ctx.s.users.items():
        was = old.get(name)
        new = ctx.c is not None and was is None
        why, sev = [], None
        if u["uid"] == "0" and name != "root" and (new or not was or was["uid"] != "0"):
            why.append("It has user ID 0, which makes it a second root"); sev = "critical"
        if u.get("password") == "EMPTY PASSWORD" and (not was or was.get("password") != "EMPTY PASSWORD"):
            why.append("It has an empty password"); sev = sev or "high"
        if new and not sev:
            system = int(u["uid"]) < 1000 and re.search(r"(nologin|false|sync)$", u["shell"])
            why.append("The account is not in the clean snapshot"); sev = "info" if system else "medium"
            if system:
                why.append("It is a system account that cannot log in, as packages create them")
            elif int(u["uid"]) < 1000:
                why.append("It has a system user ID but can log in, which is a common disguise"); sev = "high"
        if was and not sev:
            if was["shell"] != u["shell"] and re.search(r"(nologin|false)$", was["shell"]):
                why.append(f"Its shell changed from {was['shell']} to {u['shell']}, so it can log in now"); sev = "high"
            elif was.get("password") != u.get("password") and u.get("password") == "password set":
                why.append("It had no usable password before and has one now"); sev = "medium"
            elif was.get("password_day") != u.get("password_day"):
                why.append("Its password was changed after the clean snapshot"); sev = "low"
        if not sev:
            continue
        made = [e for e in ctx.messages if e.kind == "account" and e.user == name and e.ts > ctx.clean_at]
        ts = made[0].ts if made else ctx.when("/etc/passwd")
        f = Finding("ACCOUNT-02", f"Account {name} is new" if new else f"Account {name} changed", ["T1136.001"] if new else ["T1098"], sev, "high" if made else "medium", why,
                    [Evidence("/etc/passwd", u["line"], ts)] + [Evidence(e.source, e.raw, e.ts) for e in made[:3]],
                    "A new colleague, or an account that a package or deployment tool created.",
                    f"Ask who requested {name}. See what it did: last {name}; grep {name} /var/log/auth.log*", ts, name)
        yield softened(ctx, f, [name])
    for g in ("sudo", "wheel", "admin", "docker", "lxd", "disk", "shadow"):
        added = ctx.s.groups.get(g, set()) - (ctx.c.groups.get(g, set()) if ctx.c else ctx.s.groups.get(g, set()))
        for name in sorted(added):
            made = [e for e in ctx.messages if e.kind == "account" and g in e.text and name in e.text and e.ts > ctx.clean_at]
            ts = made[0].ts if made else ctx.when("/etc/group")
            f = Finding("ACCOUNT-02", f"{name} was added to the group {g}", ["T1098"], "high" if g != "docker" else "medium", "high",
                        [f"Membership of {g} leads to root rights", "Not a member in the clean snapshot"],
                        [Evidence("/etc/group", f"{g}: {', '.join(sorted(ctx.s.groups[g]))}", ts)] + [Evidence(e.source, e.raw, e.ts) for e in made[:2]],
                        "A colleague was given administrator rights.", f"Find the request or ticket that gave {name} these rights.", ts, name)
            yield softened(ctx, f, [name])


@rule("ACCOUNT-03")
def sudo_rules(ctx):
    for path, added, new in ctx.text_changes("/etc/sudoers"):
        rules = [l for l in added if not l.lstrip().startswith("#") or l.startswith("#include")]
        if not rules:
            continue
        ts = ctx.when(path)
        f = Finding("ACCOUNT-03", f"New sudo rule in {path}", ["T1548.003"], "medium", "high" if ctx.c else "low",
                    ["The lines are not in the clean snapshot" if ctx.c else "The file changed recently"], lines(path, rules, ts),
                    "Configuration management or an administrator gave a tool limited root rights.",
                    "Find out who wrote it. List what the account can do now: sudo -l -U <account>", ts, path)
        if any(re.search(r"NOPASSWD:\s*ALL|!authenticate", l) for l in rules):
            f.raise_to("high", None, "It gives full root rights without a password")
        yield softened(ctx, f, [path, "visudo"], path)


# ---- staying in ------------------------------------------------------------

@rule("PERSIST-01")
def cron(ctx):
    for path, added, new in ctx.text_changes("/", r"^(/etc/(cron|anacrontab)|/var/spool/cron)"):
        jobs = [l for l in added if not l.lstrip().startswith("#")]
        if not jobs:
            continue
        ts = ctx.when(path)
        score, reasons = signs("\n".join(jobs))
        f = Finding("PERSIST-01", f"{'New' if new else 'Changed'} scheduled job in {path}", ["T1053.003"], "medium", "medium" if ctx.c else "low",
                    ["The job is not in the clean snapshot" if ctx.c else "The file changed recently and belongs to no package"], lines(path, jobs, ts),
                    "Backups, certificate renewal and monitoring are often added as cron jobs.",
                    f"Read the job and the program it starts: cat {path}. See when it ran: grep CRON /var/log/syslog*", ts, path)
        ran = [e for e in ctx.messages if e.kind == "cron" and e.ts >= (ts or 0) - 1 and any(e.data["command"].strip() and e.data["command"].strip()[:60] in j for j in jobs)]
        if ran:
            f.evidence.append(Evidence(ran[0].source, ran[0].raw, ran[0].ts))
            f.why.append(f"It has already run ({len(ran)} time(s) in the logs)")
        targets = [t for j in jobs for t in re.findall(r"(/[\w./-]+)", j) if t in ctx.s.files and ctx.is_new(t) and t != path]
        for t in dict.fromkeys(targets):
            f.evidence.append(ctx.file_evidence(t))
            f.why.append(f"It starts {t}, which is also new")
        owner = path.rsplit("/", 1)[-1] if "/spool/" in path else "root"
        if not score and not targets and ctx.s.users.get(owner, {}).get("uid", "0") != "0" and not re.search(r"(nologin|false)$", ctx.s.users[owner]["shell"]):
            f.severity = "low"
            f.why.append("A person's own job, with nothing unusual in the command")
        if score:
            f.raise_to("high" if score >= 2 else None, "high" if score >= 3 else None, "The command " + ", ".join(reasons))
            if score >= 3 and "downloads something and runs it straight away" in reasons:
                f.techniques.append("T1105")
        yield softened(ctx, f, [path, path.rsplit("/", 1)[-1]] + (["crontab"] if "/spool/" in path else []), path)


UNIT_DIRS = r"^(/etc/systemd/(system|user)|/run/systemd/system|/usr/local/lib/systemd|/(home/[^/]+|root)/\.config/systemd|/etc/rc\.local)"


@rule("PERSIST-02")
def services(ctx):
    changes = ctx.text_changes("/", UNIT_DIRS)
    for path, added, new in changes:
        name = path.rsplit("/", 1)[-1]
        run = [l.strip() for l in added if re.match(r"\s*(Exec\w+|Environment|On(Calendar|Boot|Unit)\w*|User)\s*=", l)] or added
        ts = ctx.when(path)
        score, reasons = signs("\n".join(run))
        timer = name.endswith(".timer")
        f = Finding("PERSIST-02", f"{'New' if new else 'Changed'} {'timer' if timer else 'service'} {name}", ["T1053.006" if timer else "T1543.002"],
                    "medium", "medium" if ctx.c else "low",
                    ["The unit is not in the clean snapshot" if new and ctx.c else "The unit has new lines"], lines(path, run, ts),
                    "Software installed by hand often brings its own service file.",
                    f"Read it: systemctl cat {name}. See its log: journalctl -u {name}. Check the program it starts.", ts, path)
        for t in dict.fromkeys(re.findall(r"(?<![\w.])(/[\w./@-]+)", "\n".join(l for l in run if l.startswith("Exec")))):
            if t in ctx.s.owned or ctx.c and t in ctx.c.files and not ctx.changed(t):
                continue
            if t in ctx.s.files:
                f.evidence.append(ctx.file_evidence(t))
                f.why.append(f"It starts {t}, which belongs to no package and is new")
                if t.startswith(TEMP) or is_hidden(t):
                    f.raise_to("high", "high", "That program sits in a temporary or hidden place")
        if re.match(r"(systemd|dbus|network|cron|ssh|udev|kernel|snapd|getty)[-.\w]*", name) and path not in ctx.s.owned:
            f.raise_to("high", None, "The name copies the style of a system service, but no package owns it")
            f.techniques.append("T1036.005")
        if score:
            f.raise_to("high" if score >= 2 else None, "high" if score >= 3 else None, "The unit " + ", ".join(reasons))
        started = [e for e in ctx.messages if e.kind == "service" and name in e.text and e.ts > ctx.clean_at]
        f.evidence += [Evidence(e.source, e.raw, e.ts) for e in started[:2]]
        links = [m for p, m in ctx.s.watched.items() if m.type == "l" and p.endswith("/" + name) and ".wants/" in p and ctx.is_new(p)]
        if links:
            f.evidence.append(Evidence(links[0].path, f"→ {links[0].link}", links[0].ctime))
            f.why.append("It is enabled, so it starts again after a reboot")
        yield softened(ctx, f, [path, name, name.rsplit(".", 1)[0]], path)
    for path, m in ctx.s.watched.items():  # units dropped among the packaged ones
        if path.startswith("/usr/lib/systemd/system/") and m.type == "f" and path not in ctx.s.owned and ctx.is_new(path):
            yield softened(ctx, Finding("PERSIST-02", f"Unpackaged service file {path.rsplit('/', 1)[-1]} among the system's own", ["T1543.002", "T1036.005"], "high", "medium",
                          ["The folder is meant for packages only, and no package owns this file"], [ctx.file_evidence(path)],
                          "A vendor installer that ignores packaging rules.", f"Read it: systemctl cat {path.rsplit('/', 1)[-1]}", m.ctime, path), [path], path)


@rule("PERSIST-03")
def startup_scripts(ctx):
    for path, added, new in ctx.text_changes("/", r"^/etc/(profile|bash\.bashrc|environment)|/\.(bashrc|profile|bash_profile|bash_login|bash_logout|zshrc)$"):
        code = [l for l in added if not l.lstrip().startswith("#")]
        if not code:
            continue
        # A new home directory brings the standard files along.
        skel = ctx.s.files.get("/etc/skel/" + path.rsplit("/", 1)[-1])
        me = ctx.s.files.get(path)
        if skel and me and skel.size == me.size:
            continue
        ts = ctx.when(path)
        score, reasons = signs("\n".join(code))
        if re.search(r"alias\s+(sudo|su|ssh|passwd)=|PROMPT_COMMAND=|trap .* DEBUG", "\n".join(code)):
            score += 2
            reasons.append("replaces sudo, su or ssh, or runs on every prompt")
        shared = path.startswith("/etc/")
        f = Finding("PERSIST-03", f"Login script {path} changed", ["T1546.004"], "medium" if shared else "low", "medium",
                    ["It runs at every login" + (" of every user" if shared else "")], lines(path, code, ts),
                    "People adjust their shell all the time, and installers add PATH lines.",
                    f"Read the new lines in {path} and ask the owner about them.", ts, path)
        if score:
            f.raise_to("high" if score >= 2 else "medium", "high" if score >= 3 else None, "It " + ", ".join(reasons))
        yield softened(ctx, f, [path, path.rsplit("/", 1)[-1]], path)


@rule("PERSIST-04")
def preload(ctx):
    path = "/etc/ld.so.preload"
    text = ctx.s.rootfs(path).get(path, "")
    before = ctx.c.rootfs(path).get(path, "") if ctx.c else ""
    libs = [w for l in text.splitlines() for w in l.split("#")[0].replace(":", " ").split() if w not in before.split()]
    for lib in libs:
        ts = ctx.when(path)
        users = [r[0] for r in ctx.s.rows("proc/mapped_libraries", 2) if r[1].split(" (deleted)")[0] == lib]
        f = Finding("PERSIST-04", f"Library {lib} is forced into every program", ["T1574.006"], "critical", "high" if ctx.c else "medium",
                    ["Almost no healthy server uses /etc/ld.so.preload", "The library can change what every command shows, including this collection"],
                    [Evidence(path, text.strip(), ts), ctx.file_evidence(lib) if lib in ctx.s.files else Evidence("files", f"{lib} is not in the collected file list. It may be missing or hidden")],
                    "A few monitoring and memory-allocator products use this file. Their library belongs to a package.",
                    f"Do not trust commands on this server now. Boot from clean media and examine {lib} there.", ts, lib)
        if lib in ctx.s.owned:
            f.severity, f.confidence = "medium", "low"
            f.why.append("The library belongs to an installed package")
        elif ctx.s.data("packages/owned"):
            f.why.append("No package owns the library")
        if users:
            f.evidence.append(Evidence("proc/mapped_libraries", f"loaded in process(es) {', '.join(users[:15])}"))
        yield softened(ctx, f, [path, lib], lib)
    groups = defaultdict(list)
    for p in ctx.s.processes.values():
        for var, value in re.findall(r"(LD_PRELOAD|LD_AUDIT|LD_LIBRARY_PATH)=(\S+)", p.ld):
            for lib in re.split(r"[:\s]", value):
                if lib and lib not in ctx.s.owned and lib not in libs and (var != "LD_LIBRARY_PATH" or lib.startswith(TEMP)):
                    groups[(var, lib)].append(p)
    old = {p.ld for p in ctx.c.processes.values()} if ctx.c else set()
    for (var, lib), procs in groups.items():
        if any(f"{var}={lib}" in o for o in old):
            continue
        yield Finding("PERSIST-04", f"{len(procs)} running program(s) load {lib} through {var}", ["T1574.006"], "high", "medium",
                      ["No package owns the library", "The variable makes a program load foreign code first"],
                      [Evidence("proc/processes", f"PID {p.pid} {p.comm}: {p.ld.strip()}", p.start) for p in procs[:6]] + ([ctx.file_evidence(lib)] if lib in ctx.s.files else []),
                      "Developers and profilers use LD_PRELOAD on purpose.", f"Find where the variable is set: grep -r {var} /etc /home /root", procs[0].start, lib)
    for path, added, new in ctx.text_changes("/etc/ld.so.conf"):
        paths = [l for l in added if l.strip() and not l.startswith(("#", "include"))]
        if paths:
            ts = ctx.when(path)
            yield softened(ctx, Finding("PERSIST-04", f"New library search path in {path}", ["T1574.006"], "medium", "low", ["Programs may pick up libraries from there first"],
                          lines(path, paths, ts), "Software installed by hand adds its library folder this way.", f"List the folder: ls -la {paths[0]}", ts, path), [path], path)


@rule("PERSIST-05")
def kernel_modules(ctx):
    if not ctx.c or ctx.s.meta.get("container") == "yes":
        return
    now = {l.split()[0]: l for l in ctx.s.data("system/modules").splitlines() if l}
    old = {l.split()[0] for l in ctx.c.data("system/modules").splitlines() if l}
    odd = [l for n, l in now.items() if n not in old and re.search(r"\([A-Z]*[OE][A-Z]*\)$", l)]
    for l in odd:  # (O) out of tree, (E) unsigned
        yield Finding("PERSIST-05", f"Unsigned or foreign kernel module {l.split()[0]}", ["T1547.006", "T1014"], "high", "medium",
                      ["Not loaded in the clean snapshot", "The kernel marks it as unsigned or not part of its own tree"], [Evidence("/proc/modules", l)],
                      "Graphics, storage and VirtualBox drivers are built outside the kernel tree.", f"modinfo {l.split()[0]}", None, l.split()[0])


# ---- web -------------------------------------------------------------------

REQUEST_RUN = re.compile(r"(shell_exec|passthru|proc_open|popen|pcntl_exec|system|exec|eval|assert|create_function|subprocess\S*|Runtime\S*)\s*\(.*(\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES)|request\.|php://input|getParameter)", re.I)
RUN = re.compile(r"\b(shell_exec|passthru|proc_open|popen|pcntl_exec|system|eval|assert|create_function|gzinflate|str_rot13)\s*\(", re.I)


@rule("WEB-01")
def web_shell(ctx):
    hits = defaultdict(list)
    for row in ctx.s.data("files/web_scan").splitlines():
        path, _, rest = row.partition("\0")
        hits[path].append(rest)
    writers = {u["uid"] for n, u in ctx.s.users.items() if n in ("www-data", "apache", "nginx", "http")}
    scripts = {p for p, m in ctx.s.files.items() if m.type == "f" and re.match(r"/(var/www|srv|usr/share/nginx|usr/lib/cgi-bin)/", p)
               and re.search(r"\.(php\d?|phtml|phar|jspx?|cgi|pl|py|sh)(\.|$)|/\.htaccess$", p)}
    for path in sorted(scripts | set(hits)):
        if path not in ctx.s.files or not (ctx.is_new(path) or ctx.changed(path)):
            continue
        m, code = ctx.s.files[path], hits.get(path, [])
        by_web = str(m.uid) in writers
        direct, runs = [l for l in code if REQUEST_RUN.search(l)], [l for l in code if RUN.search(l)]
        if not (direct or runs or by_web):
            continue
        f = Finding("WEB-01", f"Possible web shell {path}", ["T1505.003"], "medium", "low", [],
                    [ctx.file_evidence(path)] + lines(path, ["line " + c.replace(":", ": ", 1) for c in (direct or runs or code)], m.ctime, 6),
                    "Admin panels, plugins and image tools also run commands. Compare with the application's own source.",
                    f"Compare with the application's release or repository. List its visitors: grep '{path.rsplit('/', 1)[-1]}' /var/log/apache2/access.log*", m.ctime, path)
        if direct:
            f.raise_to("high", "medium", "It runs commands taken from the web request")
        elif runs:
            f.why.append("It contains functions that run commands or hidden code")
        if by_web:
            f.raise_to("high" if runs or direct else None, "medium", "The web server itself wrote the file, so it probably came in through the website")
        if re.search(r"/(upload|image|img|media|avatar|files?|tmp|cache)s?/", path):
            f.raise_to("high" if direct or runs else None, None, "It is a script in a folder meant for uploads or pictures")
        rel = re.sub(r"^/var/www/(html/)?", "/", path)
        visits = [e for e in ctx.web if e.data["path"] in (rel, path) or e.data["path"].endswith("/" + path.rsplit("/", 1)[-1])]
        posts = [e for e in ctx.web if e.data["method"] == "POST" and 0 <= m.ctime - e.ts <= 5 and e.data["path"] != rel]
        if posts:
            f.techniques.append("T1190")
            f.ts = posts[-1].ts
            f.actor = posts[-1].ip
            f.evidence.insert(0, Evidence(posts[-1].source, posts[-1].raw, posts[-1].ts))
            f.raise_to("high" if direct or runs else None, "high" if direct or runs else None, f"A web request from {posts[-1].ip} arrived in the five seconds before the file appeared or changed")
        # Not counted from the file's own time, because "touch" changes that.
        since = ctx.clean_at if ctx.is_new(path) else m.ctime - 1
        ok = [e for e in visits if e.data["status"] < 400 and e.ts >= since]
        if ok:
            f.actor = f.actor or ok[0].ip
            f.evidence += [Evidence(e.source, e.raw, e.ts) for e in ok[:6]]
            f.why.append(f"It was opened {len(ok)} time(s) since the clean snapshot, by {', '.join(sorted({e.ip for e in ok}))}")
            if any(e.data["query"] or e.data["method"] == "POST" for e in ok) and (direct or runs):
                f.raise_to("critical", "high", "Those requests carried input for it")
        yield softened(ctx, f, [path, path.rsplit("/", 1)[0], path.rsplit("/", 1)[-1]], path)


# ---- running programs --------------------------------------------------------

KERNEL_NAMES = re.compile(r"^\[?(kworker|ksoftirqd|kthreadd|migration|rcu_|kswapd|kdevtmpfs|khugepaged|kauditd|jbd2|watchdog/)")
WEB_SERVERS = {"apache2", "httpd", "nginx", "php-fpm", "lighttpd", "java", "node"}


@rule("RUN-01")
def odd_processes(ctx):
    procs = ctx.s.processes
    old = {(p.exe, p.cmd) for p in ctx.c.processes.values()} if ctx.c else set()
    for p in procs.values():
        gone = p.exe.endswith(" (deleted)")
        exe = p.exe.removesuffix(" (deleted)")
        guessed = not exe and p.cmd.startswith("/")
        if guessed:  # the collector may not be allowed to read the link, for example inside a container
            exe = p.cmd.split(" ")[0]
        why, tech, sev, conf = [], [], "info", "medium"
        def up(s): return s if SEVERITIES.index(s) > SEVERITIES.index(sev) else sev
        if gone:
            upgraded = [e for e in ctx.packages if e.ts >= p.start - 1 and exe in ctx.s.owned]
            if upgraded and not exe.startswith(TEMP):
                why.append("A package update replaced the file while it was running. It needs a restart, not an investigation")
                sev = "info"
            else:
                why.append("Its program file was deleted while it kept running")
                tech.append("T1070.004"); sev = up("medium")
        if exe.startswith("/memfd:"):
            why.append("It runs from memory and was never a file on disk"); tech.append("T1070.004"); sev = up("high")
        if exe.startswith(TEMP):
            why.append("It was started from a temporary folder"); tech.append("T1036"); sev = up("high")
        if is_hidden(exe) and not exe.startswith("/memfd"):
            why.append("It was started from a hidden folder"); tech.append("T1564.001"); sev = up("high")
        if exe and (KERNEL_NAMES.match(p.comm) or KERNEL_NAMES.match(p.cmd.split("/")[-1]) or re.match(r"\[.*\]", p.cmd)):
            why.append("It has the name of a kernel thread, but kernel threads have no program file"); tech.append("T1036.005"); sev = up("high"); conf = "high"
        chain, q = [], procs.get(p.ppid)
        while q and q.pid > 1 and len(chain) < 20:
            chain.append(q); q = procs.get(q.ppid)
        base = exe.rsplit("/", 1)[-1]
        web = next((q for q in chain if q.comm in WEB_SERVERS), None)
        web_uid = ctx.s.user_of(p.uid) in ("www-data", "apache", "nginx")
        if base not in WEB_SERVERS and exe and (web and p.comm not in WEB_SERVERS or web_uid) and (p.exe, p.cmd) not in old:
            why.append(f"It was started by the web server ({web.comm}, PID {web.pid})" if web else "It runs under the web server's account")
            tech.append("T1505.003"); sev = up("high" if base in SHELLS or web_uid else "medium")
        if len(why) > 1 and sev == "high" and gone:
            sev = "critical"
        if not why or (p.exe, p.cmd) in old and sev != "critical":
            continue
        ev = [Evidence("proc/processes", f"PID {p.pid}, parent {p.ppid}, user {ctx.s.user_of(p.uid)}, program {p.exe}, command {p.cmd}", p.start)]
        if guessed:
            ev.append(Evidence("proc/processes", "The program path could not be read. It is taken from the command line, which the program can fake"))
        if p.sha256:
            ev.append(Evidence("proc/processes", f"sha256 of the running program: {p.sha256}"))
        ev += [Evidence("net", f"{s.proto} {s.state} {s.local_ip}:{s.local_port} → {s.remote_ip}:{s.remote_port}") for s in ctx.s.sockets if s.pid == p.pid]
        yield Finding("RUN-01", f"Unusual running program {base or p.comm} (PID {p.pid})", list(dict.fromkeys(tech)) or ["T1036"], sev, "high" if len(why) > 1 else conf, why, ev,
                      "Updates delete the old file of a running program, and some installers unpack to a temporary folder.",
                      f"Save the program before you stop it: cp /proc/{p.pid}/exe /safe/place/. Then look at /proc/{p.pid}/fd and its network connections.", p.start, exe)


@rule("RUN-02")
def hidden_processes(ctx):
    rows = [r for r in ctx.s.rows("proc/hidden", 2) if not r[0].startswith("#")]
    if rows:
        yield Finding("RUN-02", f"{len(rows)} process(es) hidden from listings", ["T1014"], "critical", "high",
                      ["They answer when asked for by number but are missing from the list of processes", "Something on this server filters what programs can see"],
                      [Evidence("proc/hidden", f"PID {pid}: {exe or 'no readable program'}") for pid, exe in rows[:10]],
                      "A process that starts at the exact moment of the check. The collector looks twice to rule that out.",
                      "Treat every answer from this server as unreliable. Take a memory image and examine the disk from clean media.", ctx.s.started, "proc")


@rule("RUN-03")
def listeners(ctx):
    if not ctx.c:
        return
    def ports(s): return {(k.proto[:3], k.local_port) for k in s.sockets if k.state in ("LISTEN",) and not k.local_ip.startswith("127.0.0.11")}
    old = ports(ctx.c)
    for k in ctx.s.sockets:
        if k.state != "LISTEN" or (k.proto[:3], k.local_port) in old or k.local_ip.startswith("127.0.0.11"):
            continue
        p = ctx.s.processes.get(k.pid)
        exe = p.exe.removesuffix(" (deleted)") if p else ""
        packaged = exe in ctx.s.owned
        local = k.local_ip.startswith("127.") or k.local_ip == "::1"
        f = Finding("RUN-03", f"New listening port {k.local_port}/{k.proto[:3]}", ["T1571"], "low" if packaged or local else "medium", "medium",
                    ["Nothing listened on this port in the clean snapshot", ("Only this server can reach it" if local else "Other machines can reach it")],
                    [Evidence(f"net/{k.proto}", f"{k.local_ip}:{k.local_port} held by " + (f"PID {p.pid} {p.exe} ({p.cmd})" if p else "a process that could not be identified"), p.start if p else None)],
                    "A newly installed service.", f"ss -tlnp | grep :{k.local_port}", p.start if p else None, f"port {k.local_port}")
        if packaged and exe.rsplit("/", 1)[-1].rstrip("0123456789.") in SHELLS:
            f.raise_to("medium", None, "A general-purpose interpreter or shell tool holds it")
        elif packaged:
            f.why.append("The program belongs to a package")
        elif p:
            f.raise_to("high" if not local else "medium", None, "No package owns the program")
        yield softened(ctx, f, [base for base in [exe.rsplit("/", 1)[-1]] if base])


@rule("RUN-04")
def commands(ctx):
    """Suspicious commands from shell history, the sudo log and audit records, one finding per user."""
    per = defaultdict(list)
    for e in ctx.history + ctx.sudo + [a for a in ctx.audit if a.kind == "exec"]:
        if ctx.c and e.ts <= ctx.clean_at:
            continue
        cmd = e.data.get("command", e.text)
        score, why = signs(cmd)
        if score:
            per[e.user].append((e.ts, e.source, cmd, score, why))
    old = {(p, l) for p, l, _ in _undated(ctx.c)} if ctx.c else set()
    for path, line, no in ctx.undated:
        score, why = signs(line)
        if score and (path, line) not in old:
            user = next((n for n, u in ctx.s.users.items() if path.startswith(u["home"].rstrip("/") + "/") and u["home"] != "/"), "?")
            per[user].append((None, path, line, score, why))
    for user, hits in per.items():
        kinds = {w for h in hits for w in h[4]}
        top = max(h[3] for h in hits)
        if top < 2 and len(kinds) < 2:
            continue
        odd = [h for h in hits if not ctx.from_known_address(h[0], user)]
        odd_kinds = {w for h in odd for w in h[4]}
        ordinary = max((h[3] for h in odd), default=0) < 2 and len(odd_kinds) < 2
        hits.sort(key=lambda h: (h[0] is None, h[0] or 0))
        seen, ev = set(), []
        for ts, src, cmd, _, _ in hits:
            if cmd not in seen:
                seen.add(cmd); ev.append(Evidence(src, cmd, ts))
        dated = [h[0] for h in hits if h[0]]
        tech = ["T1059.004"]
        for text, t in (("downloads", "T1105"), ("history", "T1070.003"), ("logs", "T1070.002"), ("library", "T1574.006"), ("SUID", "T1548.001"), ("security or logging", "T1562.001")):
            if any(text in k for k in kinds):
                tech.append(t)
        yield Finding("RUN-04", f"Suspicious commands by {user}", tech, ("medium" if top >= 3 else "low") if ordinary else "high" if top >= 3 else "medium", "medium",
                      [f"One of them {k}" for k in sorted(kinds)] + (["They were typed during logins from addresses already in use before the clean snapshot"] if ordinary else []), ev[:15],
                      "Administrators use many of the same commands. The combination and the timing matter more than any single line.",
                      f"Read the whole session of {user} around these times, not only these lines.", dated[0] if dated else None, user)


def _undated(snap):
    from .logs import history_events
    return history_events(snap)[1]


# ---- files -------------------------------------------------------------------

@rule("FILE-01")
def setuid(ctx):
    for path, m in ctx.s.suid.items():
        old = ctx.c.suid.get(path) if ctx.c else None
        if old and old.mode == m.mode and old.uid == m.uid and (not old.sha256 or old.sha256 == m.sha256) or path in ctx.s.owned and not ctx.changed(path) and (not old) and not ctx.c:
            continue
        if not ctx.c and path in ctx.s.owned:
            continue
        f = Finding("FILE-01", f"New SUID or SGID program {path}", ["T1548.001"], "high" if m.uid == 0 or m.mode & 0o4000 else "medium", "high" if ctx.c else "medium",
                    [f"Anyone who starts it gets the rights of {ctx.s.user_of(m.uid)}", "Not in the clean snapshot" if ctx.c else "No package owns it"], [ctx.file_evidence(path)],
                    "A newly installed package such as a mail or backup tool.", f"file {path}; sha256sum {path}; compare with the system's own programs", m.ctime, path)
        twin = [p for p, o in ctx.s.files.items() if o.sha256 and o.sha256 == m.sha256 and p != path]
        if twin:
            f.why.append(f"It is an exact copy of {twin[0]}")
        if path.startswith(TEMP) or is_hidden(path):
            f.raise_to("critical", "high", "It sits in a temporary or hidden place")
            f.techniques.append("T1564.001")
        yield softened(ctx, f, [path], path)
    old = set(ctx.c.data("files/capabilities").splitlines()) if ctx.c else set()
    for l in ctx.s.data("files/capabilities").splitlines():
        path = l.split(" ")[0]
        if l not in old and path not in ctx.s.owned:
            yield Finding("FILE-01", f"Program {path} has extra kernel rights", ["T1548.001"], "high", "medium", ["Capabilities can give root rights without the SUID mark"],
                          [Evidence("files/capabilities", l, ctx.when(path))], "Network tools such as ping use them.", f"getcap {path}", ctx.when(path), path)


@rule("FILE-02")
def package_integrity(ctx):
    old = set(ctx.c.data("packages/verify").splitlines()) if ctx.c else set()
    for l in ctx.s.data("packages/verify").splitlines():
        m = re.match(r"(\S{9}|missing)\s+(c )?\s*(/.*)", l)
        if l in old or not m or m[2] or m[1] == "missing" or "5" not in m[1]:
            continue
        path = m[3]
        real = path if path in ctx.s.files else "/usr" + path
        yield Finding("FILE-02", f"Packaged file {path} was altered", ["T1554"], "critical" if ctx.c else "high", "high",
                      ["Its content no longer matches the checksum from its package", "It matched in the clean snapshot" if ctx.c else "There is no clean snapshot to compare with"],
                      [Evidence("packages/verify", l), ctx.file_evidence(real)], "A manual fix or a vendor patch outside the package system.",
                      f"Fetch the same package version elsewhere and compare: dpkg -S {path}", ctx.when(real), path)


@rule("FILE-03")
def login_config(ctx):
    for path, added, new in ctx.text_changes("/etc/pam.d/"):
        code = [l for l in added if not l.startswith("#")]
        if not code:
            continue
        ts = ctx.when(path)
        f = Finding("FILE-03", f"Login rules changed in {path}", ["T1556.003"], "medium", "medium", ["These rules decide whether a password is accepted"], lines(path, code, ts),
                    "Two-factor and directory logins are set up in these files.", "Compare with the package's version: dpkg --verify libpam-runtime openssh-server", ts, path)
        # "auth required pam_permit.so" is the normal last line on Debian. Only "sufficient" opens the door.
        if any(re.search(r"auth\s+(sufficient|\[success=done).*pam_permit|pam_(exec|script|python)", l) for l in code):
            f.raise_to("high", "high", "A new rule accepts anyone or runs a program at login")
        yield softened(ctx, f, [path], path)
    risky = r"^\s*(PermitRootLogin\s+yes|PasswordAuthentication\s+yes|PermitEmptyPasswords\s+yes|AuthorizedKeys(File|Command)|GatewayPorts\s+yes|PermitUserEnvironment\s+yes|LogLevel\s+QUIET|UsePAM\s+no|TrustedUserCAKeys)"
    for path, added, new in ctx.text_changes("/etc/ssh/"):
        weak = [l for l in added if re.match(risky, l, re.I)]
        code = [l for l in added if not l.startswith("#")]
        if not code:
            continue
        ts = ctx.when(path)
        yield softened(ctx, Finding("FILE-03", f"SSH server settings changed in {path}", ["T1098.004" if any("AuthorizedKeys" in l for l in weak) else "T1098"], "medium" if weak else "low", "medium",
                      ["The new settings make logging in easier" if weak else "The change does not weaken logins in an obvious way"], lines(path, code, ts),
                      "Administrators tune these settings, and cloud images turn password login on.", "Show the settings in effect: sshd -T", ts, path), [path, path.rsplit("/", 1)[-1]], path)


@rule("FILE-04")
def dropped_files(ctx):
    for path, m in ctx.s.watched.items():
        if m.type != "f" or path in ctx.s.owned or not (ctx.is_new(path) or ctx.changed(path)) or path.startswith("/tmp/systemd-private"):
            continue
        temp, hidden = path.startswith(TEMP), is_hidden(path)
        prog = m.executable and re.match(r"/(usr/local/|opt/|usr/lib/systemd|etc/)", path)
        if not (temp and m.executable or hidden or prog):
            continue
        why, sev = [], "low"
        if temp and m.executable:
            why.append("A program file in a temporary folder"); sev = "medium"
        if hidden:
            why.append("A hidden file in a place where that is unusual"); sev = "medium" if m.executable else sev
        if prog and not why:
            why.append("A new program that no package owns")
        yield softened(ctx, Finding("FILE-04", f"New file {path}", ["T1564.001"] if hidden else ["T1105"], sev, "medium" if temp or hidden else "low", why, [ctx.file_evidence(path)],
                      "Installers and build tools leave such files, and administrators put scripts in /usr/local.", f"file {path}; head {path}; look up its SHA-256", m.ctime, path),
                      [path, path.rsplit("/", 1)[-1]], path)


@rule("FILE-05")
def faked_times(ctx):
    if not ctx.c:
        return
    for path, m in ctx.s.watched.items():
        if m.type != "f" or path in ctx.s.owned or not (ctx.is_new(path) or ctx.changed(path)) or m.ctime <= ctx.clean_at or m.mtime > ctx.clean_at - 86400:
            continue
        if not (m.executable or re.search(r"/(cron|systemd|sudoers|\.ssh)|\.(php|phtml|so|sh|py|service|timer)$", path)):
            continue  # listed under the other differences
        yield softened(ctx, Finding("FILE-05", f"File time of {path} may be faked", ["T1070.006"], "medium", "low",
                      ["It appeared after the clean snapshot, but claims to be older than it"], [Evidence("files/watched.meta", f"{path}  modified {_t(m.mtime)}, metadata changed {_t(m.ctime)}", m.ctime)],
                      "Copying with cp -p, rsync or tar keeps the old time. That is the usual reason.", f"stat {path}. Compare the Change and Birth times with the Modify time.", m.ctime, path),
                      [path, path.rsplit("/", 1)[0], path.rsplit("/", 1)[-1]], path)


def _t(ts):
    from datetime import datetime, timezone
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


# ---- covering tracks -----------------------------------------------------------

@rule("HIDE-01")
def log_tampering(ctx):
    if ctx.blank_records:
        yield Finding("HIDE-01", f"{ctx.blank_records} login record(s) were blanked out in wtmp", ["T1070.002"], "critical", "high",
                      ["The system never writes empty records. Log cleaners do"], [Evidence("/var/log/wtmp", f"{ctx.blank_records} records of 384 zero bytes")],
                      "A damaged disk can leave zeros, usually in whole blocks.", "Compare with copies on a log server or in backups.", None, "/var/log/wtmp")
    accepted = [e for e in ctx.logins]
    files = [e for e in ctx.syslog if re.search(r"/(auth\.log|secure)", e.source)]
    if files:
        lost = [r for r in ctx.records if r.ip and re.match(r"[0-9a-f.:]+$", r.ip) and r.ts > files[0].ts
                and not any(a.user == r.user and abs(a.ts - r.ts) <= 10 for a in accepted if a.source != "journal")]
        for r in lost:
            also = next((a for a in accepted if a.source == "journal" and a.user == r.user and abs(a.ts - r.ts) <= 10), None)
            yield Finding("HIDE-01", f"Login of {r.user} from {r.ip} is missing from the login log", ["T1070.002"], "high", "high" if also else "medium",
                          ["The binary login record has it, but the text log has no matching line although it covers that time"],
                          [Evidence(r.source, r.text, r.ts)] + ([Evidence("journal", also.raw, also.ts)] if also else []),
                          "The logging service was restarting or not running at that moment.", "Compare with the journal and with any copy on a log server.", r.ts, r.user, r.ip)
    if ctx.c:
        for path, old in ctx.c.rootfs("/var/log/").items():
            if not re.search(r"/(auth\.log|secure|syslog|messages)$", path):
                continue
            now = ctx.s.rootfs("/var/log/")
            have = {l for p, t in now.items() if p.startswith(path) for l in t.splitlines()}
            gone = [l for l in old.splitlines() if l.strip() and l not in have]
            if gone:
                yield Finding("HIDE-01", f"{len(gone)} line(s) disappeared from {path}", ["T1070.002"], "critical", "high",
                              ["Lines that were in the clean snapshot are gone, and no rotated copy has them"], lines("clean snapshot: " + path, gone, None, 5),
                              "Old rotated logs are deleted on schedule. That removes whole files, not single lines.", "Get the original from a log server or backup.", ctx.when(path), path)
    for path, m in ctx.s.log_files.items():
        before = ctx.c.log_files.get(path) if ctx.c else None
        if re.search(r"/(auth\.log|secure|syslog|wtmp|lastlog|audit\.log)$", path) and m.type == "l" and m.link == "/dev/null":
            yield Finding("HIDE-01", f"{path} points to /dev/null", ["T1070.002", "T1562.001"], "critical", "high", ["Everything written to this log is thrown away"], [Evidence(path, f"→ {m.link}", m.ctime)],
                          "Container images do this for some logs.", "Find out when the link was made and by whom.", m.ctime, path)
        elif before and m.size == 0 < before.size and not any(p.startswith(path + ".") or p.startswith(path + "-") for p in ctx.s.log_files if p not in ctx.c.log_files):
            yield Finding("HIDE-01", f"{path} was emptied", ["T1070.002"], "high", "medium", [f"It held {before.size} bytes in the clean snapshot and there is no new rotated copy"],
                          [Evidence("logs/log_files.meta", f"{path}: {before.size} → 0 bytes", m.ctime)], "A rotation set to copytruncate without keeping copies.", "Get the original from a log server or backup.", m.ctime, path)


@rule("HIDE-02")
def history_tampering(ctx):
    for name, u in ctx.s.users.items():
        for shell in (".bash_history", ".zsh_history"):
            path = u["home"].rstrip("/") + "/" + shell
            now, was = ctx.s.files.get(path), ctx.c.files.get(path) if ctx.c else None
            problem = None
            if now and now.type == "l":
                problem = f"It is a link to {now.link}, so commands are thrown away"
            elif was and was.size and not now:
                problem = f"It held {was.size} bytes in the clean snapshot and is gone"
            elif was and now and now.size < was.size * 0.5:
                problem = f"It shrank from {was.size} to {now.size} bytes"
            if problem:
                yield Finding("HIDE-02", f"Command history of {name} was cleared or disabled", ["T1070.003"], "high", "medium", [problem],
                              [Evidence("files", f"{path}: {problem}", now.ctime if now else None)], "Some people switch history off for privacy, and the shell trims long files.",
                              f"Use the sudo log and audit records to rebuild what {name} did.", now.ctime if now else None, path)


@rule("HIDE-03")
def defences_down(ctx):
    if not ctx.c or ctx.s.meta.get("systemd") != "yes":
        return
    def active(s): return {l.split()[0] for l in s.data("services/units").splitlines() if len(l.split()) > 3 and l.split()[3] == "running"}
    for unit in sorted(active(ctx.c) - active(ctx.s)):
        if re.match(r"(auditd|rsyslog|systemd-journald|fail2ban|ufw|apparmor|wazuh|falco|clamav|osqueryd)", unit):
            stop = [e for e in ctx.messages if unit.split(".")[0] in e.text and re.search(r"[Ss]topp", e.text) and e.ts > ctx.clean_at]
            yield softened(ctx, Finding("HIDE-03", f"{unit} no longer runs", ["T1562.001"], "high", "medium", ["It was running in the clean snapshot"],
                          [Evidence("services/units", f"{unit}: running → not running")] + [Evidence(e.source, e.raw, e.ts) for e in stop[:2]],
                          "It crashed, or an update is under way.", f"journalctl -u {unit}", stop[0].ts if stop else None, unit), [unit, unit.split(".")[0]])


# ---- putting it together -------------------------------------------------------

COMPARED = ("ACCOUNT-01", "ACCOUNT-03", "PERSIST-01", "PERSIST-02", "PERSIST-03", "FILE-03", "FILE-04")
CHANGES = ("ACCOUNT", "PERSIST", "FILE", "RUN-04", "RUN-01", "HIDE")


def run_rules(ctx: Context) -> list[Finding]:
    found: list[Finding] = []
    for rid, fn in RULES:
        found += [f for f in (fn(ctx) or [])]
    if not ctx.c:
        for f in found:  # "changed recently" with nothing to compare with is a hint, not evidence
            if f.rule in COMPARED:
                f.confidence = "low"
                f.why.append("Without a clean snapshot nobody can say whether this is new")
    correlate(ctx, found)
    # A login after guessing already says that the address is new.
    guessed = {(f.actor, f.subject) for f in found if f.rule == "ACCESS-02"}
    found = [f for f in found if not (f.rule == "ACCESS-03" and (f.actor, f.subject) in guessed)]
    # Drop a plain "new file" when a stronger finding already covers the same file.
    named = {f.subject for f in found if f.rule not in ("FILE-04", "FILE-05")}
    cited = {w for f in found if f.rule not in ("FILE-04", "FILE-05") for e in f.evidence if e.source.startswith("files") for w in [e.text.split("  ")[0]]}
    found = [f for f in found if not (f.rule == "FILE-04" and f.subject in named | cited)]
    found.sort(key=lambda f: (-SEVERITIES.index(f.severity), -CONFIDENCES.index(f.confidence), f.ts or 9e12, f.title))
    for i, f in enumerate(found, 1):
        f.fid = f"F{i:02d}"
    return found


def correlate(ctx: Context, found: list[Finding]) -> None:
    """A change made during an unusual login is worth more than either on its own."""
    unknown = [s for s in ctx.sessions if ctx.c and s.ip not in ctx.known_ips and s.start > ctx.clean_at]
    for f in found:
        if f.ts is None or not f.rule.startswith(CHANGES) or f.severity == "info":
            continue
        if any(w.startswith("An administrator, logged in") for w in f.why):
            continue  # already accounted for by someone we know
        # Every session open at that moment is a candidate. Only when none was, allow for
        # clocks that round to a second and take the closest one.
        near = [s for s in unknown if s.start <= f.ts <= s.end]
        if not near:
            close = [s for s in unknown if s.start - 1 <= f.ts <= s.end + 2]
            near = sorted(close, key=lambda s: min(abs(f.ts - s.start), abs(f.ts - s.end)))[:1]
        if not near:
            continue
        s = near[-1]
        guessed = any(g.rule == "ACCESS-02" and g.actor == s.ip and g.severity in ("high", "critical") for g in found)
        # A plain script or a low finding is ordinary work even from a new address. It is noted, not raised.
        weak = f.severity == "low" or f.rule == "FILE-04"
        up = "high" if f.severity == "medium" and not weak else None
        f.raise_to(up, None if weak else "high" if guessed else "medium", f"It happened while {s.user} was logged in from {s.ip}, an address never seen before the clean snapshot")
        f.actor = f.actor or s.ip
        for g in found:
            if g.rule == "ACCESS-03" and any(g.actor == x.ip and g.subject == x.user for x in near):
                g.raise_to("medium" if weak else "high", "high" if f.confidence == "high" and not weak else "medium", "The session made changes to the server")
                g.why = [w for w in g.why if not w.startswith("On its own")]
                if not any(e.text.startswith("During this session") for e in g.evidence):
                    g.evidence.append(Evidence("correlation", f"During this session: {f.title}", f.ts))
