# cairn

A scope-enforced recorder for authorised testing, in the terminal. Keep a **case**, say what you are **allowed to test**, and run your tools through cairn: it refuses what is outside the scope, writes every run to a log that shows if it is changed later, and **sends what one tool finds to the next**.

**Install:** `curl -fsSL https://raw.githubusercontent.com/CurtisD4q/cairn/main/install.sh | sh` (Linux; there are macOS builds too, which are not tested; [more ways below](#install)).

Built with [pmin](https://github.com/CurtisD4q/pmin): the screens are min-kit, with its own look and layout. It runs in a modern terminal and inside Emacs.

## Screenshots

These use a demo case and test services on the machine itself.

| | |
|---|---|
| ![A port scan: its options in plain words, the exact command, the open ports as a table, and "guard on" in the footer](screenshots/results.png) | ![Send to: a web port found by a scan, ready to open in another tool, add to the case or copy](screenshots/sendto.png) |
| **Run a tool.** Its options in plain words, the exact command, and what came back as a table, under the network guard. | **Send it on.** Pass a result to another tool or the case. |
| ![Web headers with Follow redirects on: the server points to an address outside the scope, and the step is not taken](screenshots/redirect.png) | ![A terminal: cairn run lets an in-scope nmap through, refuses one outside the scope, and the guard blocks a redirect curl tried to follow](screenshots/run.png) |
| **A redirect that leaves the scope.** Each step is checked; this one was refused and nothing was sent. | **From your own shell.** `cairn run`: checked, logged, output kept, and held to the scope by the guard. |
| ![Programs: programs opened by name, in drop-down groups](screenshots/programs.png) | ![nmap opened inside cairn: its options, target, output and Run in panes, with the case's scope above](screenshots/inside.png) |
| **Programs.** Open a program by name, or choose from drop-down groups. | **A program inside cairn.** nmap's options, target, output and Run, with the case's scope above. |
| ![In Programs, a run at a target outside the scope is refused; the output above is from an earlier run in scope](screenshots/refused.png) | ![The audit log: runs from the screens and from cairn run, refusals, and a run where the guard blocked a connection](screenshots/auditlog.png) |
| **Refused in Programs.** An address outside the scope is refused before nmap starts. | **Audit log.** Runs from the screens and from `cairn run`, refusals, and what the guard blocked. |

![The list of pages over a program's screen, with a dot beside Workbench, which is still open](screenshots/pages.png)

**Pages stay open.** A dot marks each open page; `,` and `.` step through them.

## What it does

- **One case, one target.** Type a target once. Every tool starts with it, in the form that tool needs (an address for `ping`, a web address for `curl`).
- **Scope first.** List the networks, addresses and domains you may test. Every run goes through one gate. For Port scan, Trace the route, Is it up? and Web headers, cairn checks the target and asks you to confirm. No scope set: it asks first. Outside it: you must type the target to go ahead, and the override is recorded. Name records and Who owns it are look-ups and are not scope-checked. [Programs](#programs) and [`cairn run`](#from-your-own-shell-cairn-run) refuse what is outside the scope. Read [The network guard](#the-network-guard) and [Known limits](#known-limits) before relying on it.
- **Send results on.** Select a row in a result (an open port, an IP in a trace, a name server) and open it in another tool, add it to the case, or copy it.
- **A guard at the network.** Workbench tools, programs opened in *Programs* and `cairn run` are held to the scope where they connect, not only in what their command line says: a redirect, a proxy from a config file or an address inside a script is refused at the connection, and the log lists what was blocked. No root is needed. See [The network guard](#the-network-guard).
- **From your own shell.** `cairn run -- nmap -sV 10.0.0.5` runs any command through the same gate, into the same case and log, and keeps what it printed with its hash in the log.
- **Programs, in the Mint layout.** *Programs* opens a command-line program inside cairn: its options, the exact command, Run and what came back, in panes. For programs that reach other machines, every command must name targets cairn can read, all in the case's scope.
- **Plain words, exact command.** Tools explain their choices and show the command, so you can see and learn what is being run.
- **One audit log and a report.** Runs, changes and refusals go in the case's log with the time, the command and, where there is one, the target and scope result. A run is written down before it starts; if it cannot be, it is not started. Secrets on a command line are masked. Save the case as a Markdown report.
- **Private by default.** Everything cairn writes is readable by you alone, scratch files stay out of the shared `/tmp`, and cairn sends nothing anywhere itself (see [Where things are kept](#where-things-are-kept)).

## Built with pmin

cairn is a program built with pmin (tier `example` in `pmin.json`). The screens come from min-kit; the values, wording, scope rules and the chained log from min-base and min-tools; *Programs* is min-wrap, held to the case's scope.

Inside cairn, `internal/gate` is the one way a command leaves: it checks the scope, writes the log line, and only then lets the caller run it. The screens and `cairn run` all go through it. `internal/guard` then holds the run to the scope while it runs; callers hand it a policy and get a report back, and know nothing of how it works. `internal/store` is the only package that knows where and how cases, logs and saved output are kept.

### The defender pages

Looking after the machine cairn runs on is a different job from testing someone else's, so it is not in the `cairn` command. It is a second command, `cairn-defend` (`make defend`): cairn with these pages added, using the same cases and logs. They live in `internal/defend` and are added through an extension point (`ui.Extension`), so `cairn` itself contains none of their code.

| Page | Module | What cairn adds |
|---|---|---|
| What's wrong, Health | min-lookout | Five security checks and two symptoms, as data |
| Threats | min-conduit | The ssh and sudo logs as sources, a "Pick out addresses" step, and three ready-made hunts |
| Machines, Keys | min-bridge | Saving a result as a machine, checked against the case's scope |
| Hardening | min-warden | Its lockout guard, served by cairn itself |

These modules never import an engine, so cairn plugs them in itself (`plug` in `internal/defend`): Warden reads and changes the firewall with min-netfilter, and Bridge opens serial consoles with min-serial. They write into the open case's audit log.

## Tools in this version

| Tool | Program | For |
|---|---|---|
| Port scan | `nmap` | which ports are open, and what is behind them |
| Trace the route | `traceroute` | the path to a host |
| Is it up? | `ping` | whether a host answers, and how fast |
| Web headers | `curl` | what a web server says about itself, redirects, HSTS |
| Name records | `dig` | A, AAAA, MX, NS, TXT, CNAME, SOA, and reverse lookups |
| Who owns it | `whois` | registrar, dates, name servers, network owner |
| Open ports here | `ss` | what this computer is listening on |

Tools that are not installed are listed as such; opening one shows the package name for Debian and Ubuntu.

The tools, checks and log hunts are written for Linux. There are macOS builds, but `ss` and `journalctl` are Linux programs, the login-key check needs GNU `find`, and the output parsers are tested against Linux output, so expect parts not to work on macOS.

## Programs

*Programs* opens command-line programs inside cairn, in the Mint layout: options in panes, the exact command, Run, and what came back, the way min-wrap shows it, in cairn's own frame.

![nmap opened inside cairn: its options, targets, output and Run in panes, with the case's scope above](screenshots/inside.png)

- **Open a program…** takes any program's name. It is checked in the background first: programs that draw their own screen (vim, less), parts of the shell (cd) and programs with windows are not opened, and you are told why. Programs opened this way are kept in the list (in `programs/` beside the cases).
- The list also shows the programs min-wr keeps (its *Your programs*) and the standalone copies it makes (`min-wr --make nmap` puts `nmap-min` in `~/.local/bin`), in drop-down groups by what they do. Choose one, then the screen it starts at.
- **Scope.** For a program that reaches other machines (nmap, curl, ssh, rsync, dig… and anything in the *Act on targets* group), each run is also under [the network guard](#the-network-guard), and cairn reads each command for its targets: addresses, networks, names, web addresses, a scanner's own forms (`192.168.1.*`, `10.0.0.1-50`, `10.0.0.5,9`), an address written as one number, a value joined to a short option (`-xhttp://proxy:3128`), and every line of a file of targets (`nmap -iL`). If any is outside the case's scope, or there is no scope, the command is refused and does not start. So is a command in which cairn can see no target, or one it cannot read: it is not let through on the benefit of the doubt. A bare word is read as a machine's name, so write a file that does not exist yet as `./out.txt`, not `out.txt`. See [Known limits](#known-limits).
- **Audit log.** Commands run from inside these screens, and refusals, go in the case's audit log. Every run is written to the file before it starts and again with how it ended, tied together; the log shows one line for each. If the log cannot be written, the run is not started. A run that was cut off shows as "started; no result was recorded". Each line carries the hash of the line before it: `cairn audit verify` says whether the log has been changed since it was written and where, and `cairn audit head` prints its line count and last hash to keep somewhere else, which is what shows lines cut off the end.
- Settings typed into a program stay while cairn runs, so it opens as you left it; secrets typed into one are wiped when cairn closes, and are masked in the log.

cairn looks for Mint programs in `~/.local/bin/min-interfaces`, `~/.local/bin`, `/usr/local/bin` and, when `MIN_INTERFACES_DIR` is set, that checkout's `apps` folder; set `MIN_APP_DIRS` to a `:`-separated list of folders to look there instead. Only executable files whose names end in `-mint` are asked what they are. An app built with `min-g --build` carries no description cairn can read, so it opens on its own. cairn does not check its targets or see what it runs; it logs only that the app was opened, as *handed over (not checked)*. Inside tmux, kitty or WezTerm such an app can instead open **beside cairn**, in a pane of its own; that is logged as *opened beside cairn*, and cairn does not see it end.

## From your own shell: cairn run

```
cairn run -- nmap -sV -p 22,443 10.0.0.5
cairn run --case acme -- ./my-scanner https://app.lab.test/
```

The command runs as it would without cairn, in your terminal, after going through the same gate as the screens:

- **Scope.** A program cairn knows reaches other machines is held to the same rules as in *Programs*. Any other program is held to the machines its command names, and runs if it names none.
- **The log.** The run is written to the case's audit log before it starts, and again with how it ended. Secrets on the command line are masked.
- **The network guard** confines the command and everything it starts to the scope (see below). `--override` turns it off for that run, since going outside is what you asked for.
- **Evidence.** What the command prints is kept in the case (up to 100 MB a run), and its SHA-256 goes in the log line and the report. The log's chain vouches for the hash, and the hash for the file: `cairn audit verify` checks both.
- **Refused** commands exit with status 3 and nothing is run. Otherwise `cairn run` exits as the command did.
- `--override` lets you go ahead outside the scope after typing the target at the terminal; the log says you did. `--quiet` leaves out cairn's own line at the end.

The command's output goes through cairn, so programs see a pipe, not a terminal: colours and progress bars may be off, and full-screen programs are better opened from *Programs*.

## The network guard

The gate reads a command's words. The guard watches where it connects. For a Workbench tool that is scope-checked, a program in *Programs* that reaches other machines, and every `cairn run` that is not overridden, each connection and each addressed send the command makes (and any program it starts) is judged before it leaves:

- **Allowed:** addresses and networks in the scope; the addresses of the names the run was let through for, looked up once when it starts; and look-ups to this machine's own name servers.
- **Refused:** everything else, including this machine's other addresses if they are not in scope. The command sees "operation not permitted", cairn prints what was blocked, and the log line and the report list it.

It needs no root, no firewall rules and no other program: cairn starts the command with a kernel filter (seccomp) that pauses those calls, and answers them itself. It needs Linux 5.6 or later on a 64-bit Intel or ARM machine. Where it cannot run, the command still runs with its command line checked, and the screen and the log say **guard off** and why.

What to know:

- Under the guard a command cannot gain privileges, so `sudo` inside it fails. A program installed with privileges of its own (setuid, or file capabilities) is run without the guard, and the log says so. `ping` is the usual one; where the system lets you ping without those privileges, it is guarded like anything else. To scan as root, run cairn itself as root.
- A name is allowed by the addresses cairn finds for it. A site that answers with different addresses each time may be blocked on some of them; add its network to the scope.
- A scanner run as root may send link-layer frames (nmap's ARP and Ethernet sends on its own network). They carry no address the guard could read, and the scanner cannot work without them, so they are let through and the log says the guard did not judge them. nmap's `--send-ip` avoids them.
- The screens of a program in *Programs* start it by name, so the guard is put around it by a stand-in of that name, first on cairn's own PATH for as long as cairn runs. A program started by its full path, or one handed the whole terminal (an app built with `min-g`), is not under the guard; the log says so.
- It is a guard against mistakes, not against a hostile program: a program written to race the check could get a connection past it.

## Install
## Install

One command downloads the latest release, checks it against its checksum and installs it:

```
curl -fsSL https://raw.githubusercontent.com/CurtisD4q/cairn/main/install.sh | sh
```

The command installs the latest release, which can be older than `main` and this README.

That is the whole job: no Go, no source checkout and no access to any other repository is needed. `cairn` goes into `~/.local/bin`, with `cairn.el` for Emacs beside its data. If that folder is not on your PATH, the installer prints the line to add. After that, run `cairn` from anywhere. To install for everyone in `/usr/local` instead, add `-s -- --system` after `sh`.

The command makes two checks before it installs anything. The checksum shows the download arrived whole. The build attestation shows who built it: that the archive came out of this repository's release workflow. The second check needs the [GitHub CLI](https://cli.github.com), logged in; without it the script says so and goes by the checksum. Put `ATTEST=require` before `sh` to refuse the install unless both checks pass.

Or by hand, which also works on a machine with no internet: download the archive for your machine and `SHA256SUMS` from Releases, carry them over, and run `sha256sum -c --ignore-missing SHA256SUMS`. Where the GitHub CLI is available, `gh attestation verify cairn-*.tar.gz --repo CurtisD4q/cairn --signer-repo CurtisD4q/pmin` checks who built it. Then unpack it and run `./cairn install`. The download can be deleted afterwards.

To remove it: `cairn uninstall`. Your settings and data are kept.

### Build from source

Most people do not need this; the install command above is enough. Building needs Go and access to the private pmin libraries, which are not public:

```
git clone https://github.com/CurtisD4q/cairn
cd cairn
export GOPRIVATE='github.com/CurtisD4q/*'
make install        # builds, then installs into ~/.local/bin
```

After `make install` the cloned folder can be deleted. To clone and fetch the libraries over SSH instead of HTTPS, tell git once: `git config --global url."git@github.com:".insteadOf "https://github.com/"`, and clone `git@github.com:CurtisD4q/cairn.git`.

## Using it

cairn opens on a menu of its pages: Workbench, Case, Programs, Audit log, Guide and Theme. Open **Case** and add your scope, for example `10.0.0.0/24` or `example.com` (a domain covers its subdomains; `*.lab.test` covers only the subdomains). On the **Workbench**, type a target, pick a tool, and choose **Run**. In the results, select a row to send it on. **Guide** in the app is a one-page guide.

![The workbench after some runs: the case, the tools grouped by what they do, and recent runs](screenshots/workbench.png)

Keys: arrows move, Enter opens or changes, Tab (or `1`–`3` on many screens) moves between panes, `/` filters a list, `m` opens the list of pages (Enter opens one), `,` and `.` step through the pages you have open, `?` lists every key (the footer shows the case and messages, not keys; the Guide has the full list too), `b` goes back, `q` quits; the mouse works. A scope-checked tool asks before it runs, showing the exact command. Pages stay open as you move between them, and cairn starts on the page you were last on. `MIN_KEYS=emacs` or `vim` adds those key styles. Colours follow the Mint theme screen, or `MIN_PALETTE`.

## In Emacs

`emacs/cairn.el` adds `M-x cairn`. If `mint.el` (part of min-kit, which is private) is installed, cairn is started with it (handover in terminal Emacs, Emacs keys, your theme's colours). Otherwise it runs in a `term` buffer. `M-x cairn-cases` opens the folder of cases and saved reports in Dired.

The installer puts `cairn.el` in cairn's data folder. Load it from your init file:

```elisp
(load "~/.local/share/cairn/cairn.el")
```

After a `--system` install the file is `/usr/local/share/cairn/cairn.el`. The installer prints the right line.

## Where things are kept

Cases, audit logs, reports and the output kept by `cairn run` (in `NAME.evidence/`) are in `~/.local/share/cairn/cases/` (or `$CAIRN_HOME/cases/`). cairn creates folders as `0700` and files as `0600`. Programs you open by name are listed in `programs/` beside it.

While it runs, cairn sets the file mode mask to `077`, so files written by the programs it starts (a scan saved with `-oN`, a program screen's results folder) are readable by you alone unless the program says otherwise. Scratch files, cairn's and those programs', go to a folder of their own in your runtime directory (`$XDG_RUNTIME_DIR/cairn`, in memory and cleared at logout) or, without one, under cairn's data folder; it is removed when cairn exits. A saved report writes your home folder as `~`. cairn sends nothing anywhere itself; the tools talk to the targets you point them at, and `dig` and `whois` ask public servers. A target always sees the address a scan comes from: cairn keeps your files private, it does not hide you on the network.

## Safety, and what it does not do

- The seven built-in tools run directly, never through a shell. Their targets are checked, and anything that could be taken for an option (a leading `-`) is refused. `nmap`, `traceroute`, `ping` and `whois` get the target after `--`, `curl` gets it after `--url`, and `dig` gets it as a plain argument.
- The scope check judges text only. It does not resolve names, so a domain cannot be matched against an address range; use the address, or add the domain.
- cairn helps you stay within your permission. It does not give you any. Only test what you are authorised to test.

## Known limits

- **What is not under the guard.** Runs you override, look-ups, programs installed with privileges of their own, and programs handed the whole terminal. For those the gate reads the command's words only, so it cannot see a proxy set in the environment or a config file (`HTTPS_PROXY`, `~/.curlrc`, an ssh `ProxyJump`), targets inside a script, or where `curl -L` is sent. The log line of every run says whether the guard was on.
- **Look-ups are not confined.** Name records and Who owns it ask public servers by design, and under the guard a command may always ask this machine's name servers.
- **Forms the gate does not read.** Short address forms (`127.1`) and a bare name joined to a short option (`-xproxy`) are not seen as targets. Under the guard they are still stopped at the connection.
- **Refusals that are wrong.** A bare word is read as a machine's name, so `-X GET` or `-o out.html` can be refused as outside the scope. Write files as `./out.html`; for anything else use `cairn run --override`, which is logged and unguarded.
- **Secrets.** Common forms are masked in the log (`--password`, `--token`, `-u user:pass`, a password in a web address, `Authorization` headers, and options a program's description marks as secret). An unusual option may still be written in full, and output kept by `cairn run` is whatever the command printed. Check the log and report before sharing them.
- **Evidence.** Output is kept for `cairn run` only, not yet for the Workbench or *Programs*.
- **The defender pages** (`cairn-defend` only): *What's wrong* may report "fine" when your account cannot read the logs or files, and *Pick out addresses* finds IPv4 addresses only.

## Not tested here

ufw, systemd actions and a live ssh server were not available on the machine cairn was built on, so those paths are tested against saved output only. Each pack's README says the same for its part.

## Accessibility: where it stands

Built in: every option explained in plain words, the exact command always on screen, state always written out (never colour alone), consistent screens, keyboard and mouse, Emacs and vim key styles, and fallbacks for terminals without colour or Unicode.

Not yet done: it has **not been tested with a screen reader or braille display**, and has **not been tested with people who have learning disabilities**. A full-screen terminal interface that redraws in place is hard for screen readers; a plain, append-only mode is the planned answer. Two first steps exist: `MIN_ACCESSIBLE=1 cairn` puts the terminal's own cursor on the selected row and stops the screen changing on pointer movement, and `cairn --screen NAME --text` prints a page as plain text. Treat the above as groundwork, not a claim.

## Development

```
go work init . ../min-kit    # to build against a local checkout; go.work is git-ignored
go vet ./... && go test ./...
emacs --batch -L emacs -l emacs/cairn-tests.el -f ert-run-tests-batch-and-exit
```

Tests include live runs of `ss`, `curl`, `ping`, `traceroute` and `nmap` against this computer only; they skip any program that is not installed.

## Licence

Apache-2.0, as min-kit.
