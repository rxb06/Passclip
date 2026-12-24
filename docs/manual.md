# Manual

This describes Passclip 1.6.0. The examples are real sessions. `tests/lab/manual.py` runs them again on Linux, with the real `pass` and GPG, and fails if the program prints something else. macOS has not been tested.

The examples use a store with four entries: `web/github`, `web/gmail`, `web/helpdesk` and `old/forum`.

- [Setting up](#setting-up)
- [Finding and copying](#finding-and-copying)
- [What an entry looks like](#what-an-entry-looks-like)
- [Looking: ls, find, cat](#looking-ls-find-cat)
- [Changing: add, edit, passwd, mv, cp, rm, undo](#changing-add-edit-passwd-mv-cp-rm-undo)
- [One-time codes: otp](#one-time-codes-otp)
- [Backups: backup, restore](#backups-backup-restore)
- [Several machines: sync](#several-machines-sync)
- [Weak and old passwords: health](#weak-and-old-passwords-health)
- [CSV files: import, export](#csv-files-import-export)
- [Settings: config](#settings-config)
- [Scripts: run, and working without a terminal](#scripts-run-and-working-without-a-terminal)
- [Files and variables](#files-and-variables)
- [Problems](#problems)

## Setting up

```console
$ passclip setup
ok  Programs: all there.
You have no GPG key yet. Name and email label the new one; nothing is sent.
Name: Alice
Email: alice@example.com
...
ok  Store created: /home/alice/.password-store
ok  Keys: recorded. Passclip stops if they change.
Keep a history of changes with git? [Y/n]:
ok  History: on.
Remote address (Enter to skip):
--  Remote: none, so the history exists only on this machine.
ok  Encryption and decryption work.
ok  Copying works.
Next: 'passclip add' for a first entry, or 'passclip import <file.csv>'.
```

GPG opens a window of its own and asks for a passphrase for the new key. Its messages are left out above. Copying is tested with a harmless text, which replaces what was in your clipboard.

You can run `setup` again at any time. It skips what is already in order. It needs a terminal.

`passclip setup --check` changes nothing. Lines with `!!` are problems, and the line below says what to do. The exit code is 1 if there is a problem.

```console
$ passclip setup --check
ok  Programs: all there.
ok  Store: /home/alice/.password-store
ok  Keys: the ones you accepted.
ok  History: on.
--  Remote: none, so the history exists only on this machine.
ok  Encryption and decryption work.
Next: 'passclip add' for a first entry, or 'passclip import <file.csv>'.
```

## Finding and copying

`passclip` followed by part of a name copies the password of that entry:

```console
$ passclip git
web/github: password copied, clears in 45s
  u username   o OTP   s details   Enter done
```

It then waits for a key. `u` copies the username, `o` the one-time code, `p` the password again, and `s` shows the details. Enter ends it. Only the keys that make sense for the entry are offered.

An option copies something else first:

| Option | |
|---|---|
| `-u` | the username, or the email address if there is no username |
| `-o` | the one-time code |
| `-s` | nothing is copied; shows the details with the password hidden |

`r` reveals the password in the details:

```console
$ passclip git -s
web/github
  Password:  ••••••••
  Username:  alice
  Url:       https://github.com
  otp:       ••••••••
  Strength:  █████ Strong
  p password   u username   o OTP   r reveal   Enter done
  Password:  Xk9#mQ2$vL7!pR4@wN8z
  p password   u username   o OTP   Enter done
```

`passclip` alone asks what you are looking for. Enter without a word lists the entries.

### How a search works

Only names are searched. Upper and lower case do not matter. These rules are tried in order, and the first one that fits exactly one entry decides:

1. the full name, as in `web/github`
2. the last part of the name, as in `github`
3. every word appears somewhere in the name, in any order, as in `git web`

If several entries match, you choose. The shortest name comes first and at most 15 are listed.

```console
$ passclip web
  1  web/gmail
  2  web/github
  3  web/helpdesk
Number, or more letters: help
web/helpdesk: password copied, clears in 45s
  u username   s details   Enter done
```

If nothing matches, you are asked for another word. Enter cancels both questions.

To search for a word that is also a command, put `--` in front: `passclip -- run`.

`edit`, `passwd`, `rm` and `otp` search in the same way. `cat`, `mv`, `cp` and `run` need the full name.

### The clipboard

A copied value is cleared after 45 seconds, unless you have copied something else in the meantime. A one-time code is cleared two seconds after it expires. `passclip config clip_timeout 30` changes the 45 seconds.

## What an entry looks like

An entry is text, stored in one encrypted file. The first line is the password. A line such as `username: alice` is a field. Everything else is notes.

```
the password
username: alice
url: https://example.com
otp: JBSWY3DPEHPK3PXP
any other text
```

A field name starts with a letter or digit, has at most 32 characters, and consists of letters, digits, `.`, `_` and `-`. A line such as `web site: x` has a space before the colon and is therefore a note. So is a second password, as in `password: x`. If a field is there twice, Passclip uses the last one. `pass show` prints the entry as it is.

Folders are part of the name: `web/github` is the entry `github` in the folder `web`. Names may contain spaces, and then need quotes in the shell. They cannot start with `/`, `-` or `.`, cannot contain `..`, and have at most 200 characters. These characters are refused: `` ` $ ( ) { } | ; & < > ! \ ``.

## Looking: ls, find, cat

### ls, find

`passclip ls` prints all names, one on each line. With words, it prints the names that contain all of them. A word that ends in `/` has to match from the start of the name. `find` does the same as `ls`.

```console
$ passclip ls
old/forum
web/github
web/gmail
web/helpdesk
$ passclip ls web/
web/github
web/gmail
web/helpdesk
$ passclip find git
web/github
```

If nothing matches, the exit code is 1. Entries that are links are not listed.

### cat

`passclip cat` prints an entry **with its password**. It needs the full name. Secrets for one-time codes stay hidden.

```console
$ passclip cat web/github
web/github
  Password:  Xk9#mQ2$vL7!pR4@wN8z
  Username:  alice
  Url:       https://github.com
  otp:       ••••••••
  Strength:  █████ Strong
$ passclip cat web/github --field username
alice
$ passclip cat github
Error: Entry 'github' not found.
Close matches:
  web/github
```

| Option | |
|---|---|
| `-f NAME`, `--field NAME` | prints one value and nothing else, also `password`, `otp` and `notes` |
| `-c`, `--clip` | copies the password, or the value of `--field`, and prints nothing of it |

`--field otp` prints the secret itself. For a code, use `passclip otp`.

## Changing: add, edit, passwd, mv, cp, rm, undo

### add

```console
$ passclip add shop/books
Username: alice
Password (Enter to generate):
Password generated.
More? u url   n notes   o otp   Enter save
Saved 'shop/books'.
shop/books: password copied, clears in 45s
  u username   s details   Enter done
```

Without a name, `add` asks for one. A password that you type is not shown and is asked for only once. It is not copied after saving, so check it with `passclip shop/books -s` and `r`. Each press of `n` adds one line of notes. A line such as `PIN: 1` becomes a field. If you have filled in that field already, as with `username: x`, the line gets `- ` in front and stays a note.

If the entry exists, you are asked before it is replaced. Replacing drops all of its old fields.

`--raw` reads the whole entry from stdin, in the format shown above. It does not replace an existing entry unless you add `--force`:

```console
$ printf 's3cret-from-ci\nusername: bot\n' | passclip add --raw ci/deploy
Saved 'ci/deploy'.
$ printf 'another\n' | passclip add --raw ci/deploy
Entry 'ci/deploy' already exists. Pass --force to replace it.
```

### edit

```console
$ passclip edit gmail
Edit web/gmail:
  p password   u username   l url   o otp   e editor   Enter cancel
New username for web/gmail: alice@example.org
Updated username for 'web/gmail'.
```

Press one of the keys and type the new value. Enter without a value cancels, except for the password, where it generates one.

| Option | |
|---|---|
| `--field NAME` | changes this field, or adds it. `notes` replaces all notes with one line, and asks first if there are several |
| `--editor` | opens the whole entry in `$EDITOR` |

To remove a field or write several lines of notes, use `--editor`. `edit` needs a terminal.

A line that starts with `otpauth://` holds the secret for one-time codes, and `--field notes` leaves it in place. `cat --field notes` prints that line, and `run` passes it on in `PASS_NOTES`. `--field otp` and `PASS_OTP` only know a field called `otp`.

### passwd

`passclip passwd` changes the password and keeps everything else. It only works on entries that exist.

```console
$ passclip passwd helpdesk
New password for web/helpdesk (Enter to generate):
web/helpdesk: password copied, clears in 45s
```

A new password is copied if it was generated. The program never prints it.

| Option | |
|---|---|
| `-g`, `--generate` | generates one without asking for a password |
| `--length N` | the length, at least 8. The default is 20 |
| `-n`, `--no-symbols` | letters and digits only |

`--length` and `--no-symbols` imply `-g`. If you gave only part of the name, you are asked before the password is replaced:

```console
$ passclip passwd -g helpdesk
Replace the password of 'web/helpdesk'? [y/N]: y
web/helpdesk: password copied, clears in 45s
```

This changes your copy. You still have to change the password on the website.

### mv

```console
$ passclip mv web/github dev/github
Moved 'web/github' to 'dev/github'.
$ passclip mv dev/github web/
Moved 'dev/github' to 'web/github'.
$ passclip mv old archive
Moved 1 entry from 'old/' to 'archive/'.
```

If the new name ends in `/` or is an existing folder, the entry or folder goes into it. You are asked before an existing entry is replaced; `-f` or `--force` skips the question.

`mv` refuses to move an entry or folder to a place that is encrypted to other keys.

### cp

```console
$ passclip cp web/github web/github-work
Copied 'web/github' to 'web/github-work'.
$ passclip cp web copy
Error: 'web' is a folder.
Pass -r to copy it: passclip cp -r web copy
$ passclip cp -r web copy
Copied 4 entries from 'web/' to 'copy/'.
```

`-r` or `--recursive` copies a folder. Otherwise `cp` follows the rules of `mv`.

### rm

```console
$ passclip rm gmail
Delete 'web/gmail'? [y/N]: y
Deleted 'web/gmail'. Run 'passclip undo' to restore.
$ passclip rm -r web
  web/github
  web/helpdesk
Delete 2 entries under 'web/'? [y/N]: y
Deleted 2 entries under 'web/'. Run 'passclip undo' to restore.
```

`-r` or `--recursive` deletes a folder. `-f` or `--force` deletes without a question and then needs the full name.

A deleted entry stays in the git history of the store, if there is one, and in the copies for `undo`. Both are encrypted.

### undo

`passclip undo` reverses the last change: an `add` or `import` that replaced something, `edit`, `passwd`, `mv`, `cp`, `rm`, `otp --add`, or another `undo`.

```console
$ passclip rm -f web/helpdesk
Deleted 'web/helpdesk'. Run 'passclip undo' to restore.
$ passclip undo
Undo rm from 2026-12-24 14:44:35 UTC:
  web/helpdesk
Restore? [y/N]: y
Restored 'web/helpdesk'.
$ passclip undo --list
   1  2026-12-24 14:44:38 UTC  undo       web/helpdesk
```

`passclip undo 3` takes the third change of the list. `--yes` skips the question. The newest 50 changes are kept.

It cannot take back a new entry (use `rm`), or changes that came from `pass` or `sync`. For those there is the git history: `pass git log`. If an entry has changed since, `undo` says so and saves that version first.

The copies are encrypted with your key and stay on this machine.

## One-time codes: otp

```console
$ passclip otp github
web/github: OTP 560 098 (valid for 21s) copied, clears in 23s
```

`--print` prints the code without the space and copies nothing.

`-a` or `--add` stores the secret that a website shows when you turn on two-factor login:

```console
$ passclip otp --add helpdesk
Paste your OTP secret (base32 key) or otpauth:// URI.
OTP secret for web/helpdesk:
OTP secret saved to 'web/helpdesk'.
web/helpdesk: OTP 560 098 (valid for 21s) copied, clears in 23s
```

What you paste is not shown. If the clipboard holds such a secret, you are asked whether to use it. The question shows its first four characters. If the entry has a secret already, you are asked before it is replaced.

Codes that change with time work, with 6 to 8 digits and a period of up to 300 seconds, and so do those of Steam. Codes that count up (HOTP) do not.

## Backups: backup, restore

### backup

```console
$ passclip backup
Folder for the backup: ~/backups
This backup can include your GPG secret key.

  With the key     This file and your two passphrases recover all entries on a new machine.
                   Anyone who gets all three has your passwords, and that key wherever you use it.
  Without the key  The file is useless unless you keep the key somewhere else.
                   Lose the key and these passwords are gone.

Include the key? [Y/n]     (q to cancel): y
Backup passphrase (Enter to generate one):
Write this down now. It is not shown again.

  vhpq-qwqh-weaf-ncaw-aagv-3exp

Type the last group: 3exp
GPG may ask for the passphrase of your key.
Backup written: /home/alice/backups/passclip-20261224-144538.pcb
  4 entries, with the key Alice <alice@example.com>
To recover you need this file, the backup passphrase, and the
passphrase of the key.
Nobody can help if one of them is lost.
```

A passphrase of your own needs 12 characters or more, and common ones are refused. The folder has to exist. It is remembered, and `passclip backup <path>` uses another folder or file. An existing file is never replaced.

The file holds the entries, the `.gpg-id` files and their signatures. It holds no git history, no copies for `undo` and no settings.

| Option | |
|---|---|
| `--with-key`, `--no-key` | answers the question about the key |
| `--passphrase-fd N` | reads the passphrase from file descriptor N |

With both, `backup` needs no terminal:

```bash
passclip backup --no-key --passphrase-fd 3 ~/store.pcb 3< ~/backup-passphrase
```

### restore

`--check` tests the file and changes nothing. It is worth doing now and then, because it also tells you whether you still know the passphrase. It does not test the passphrase of your GPG key.

```console
$ passclip restore --check store.pcb
Backup passphrase:
Backup from 2026-12-24 14:45:56 UTC
  4 entries, with the key E33D29FE3153CA52ECF301D454F9A85A86D2EC04
  New entries are encrypted to: E33D29FE3153CA52ECF301D454F9A85A86D2EC04
  Against /home/alice/.password-store: 0 new, 0 different, 0 missing from the backup
The file is good.
```

Without `--check`, the store is written, and the key imported if it is in the file:

```console
$ passclip restore --replace store.pcb
Backup passphrase:
Backup from 2026-12-24 14:45:56 UTC
  4 entries, with the key E33D29FE3153CA52ECF301D454F9A85A86D2EC04
  New entries are encrypted to: E33D29FE3153CA52ECF301D454F9A85A86D2EC04
  Against /home/alice/.password-store: 0 new, 0 different, 0 missing from the backup
Restore it? [y/N]: y
The old store is now /home/alice/.password-store.before-restore-20261224-144604
Restored 4 entries to /home/alice/.password-store.
A backup has no git history. 'passclip setup' starts a new one.
```

If there is a store already, `restore` stops unless you add `--replace`. The old store is renamed, as shown above. If the key is not in the file, import it first with `gpg --import`.

`--yes` skips the question, and `--passphrase-fd N` works as for `backup`.

On an empty machine you need the backup file with the key in it, the passphrase of the backup and the passphrase of your GPG key. Install Passclip, then run `passclip restore <file>`.

## Several machines: sync

`sync` fetches the changes from a git remote and sends yours. `setup` asks for the address of the remote. Use a private repository, because the names of your entries are not encrypted.

```console
$ passclip sync
Sent: 1 entry. Done, 'origin' has the same history.
$ passclip sync
Already up to date with 'origin'.
```

### A second machine

Make a backup with the key, take it to the other machine, and use a clone there so that both share one history:

```bash
passclip restore store.pcb
mv ~/.password-store ~/store-from-backup
git clone <address> ~/.password-store
passclip setup
```

When `passclip ls` shows your entries, you can delete `~/store-from-backup`.

### Both sides changed an entry

`sync` changes nothing and prints the commands for both choices:

```console
$ passclip sync
Error: Both sides changed: web/gmail.
Nothing was changed. Keep the version of this machine, or the other one:
  git -C /home/alice/.password-store -c merge.default=binary merge --no-ff --no-edit -s recursive -X no-renames -X ours origin/main
  git -C /home/alice/.password-store -c merge.default=binary merge --no-ff --no-edit -s recursive -X no-renames -X theirs origin/main
Then run 'passclip sync' again.
```

The command with `ours` keeps the version of this machine, the one with `theirs` the other. This applies to every entry that is named. Entries that only one side changed are merged either way. If one side deleted the entry, `sync` also prints the commands to keep it or delete it. The version you did not choose stays in the git history.

### The keys have changed

The files named `.gpg-id` say which keys new entries are encrypted to. There is one for the store, and a folder can have its own. Passclip remembers the keys you accepted. If they change, it saves nothing until you accept the new ones. Reading, `rm` and `backup` still work.

```console
$ passclip sync
Received: 0 entries.
Error: The keys this store encrypts to have changed:
  .gpg-id: added eve@example.invalid
If you made this change, accept it with 'passclip setup'. Reading still works.
```

If you did not make this change, someone who can push to your repository did. Do not accept it. Find the commit, take the file back to the state before it, and sync again:

```bash
pass git log --oneline -- '.gpg-id' '*/.gpg-id'
pass git checkout <commit>^ -- .gpg-id
pass git commit -m "Take back the key change"
passclip sync
```

If the message calls the file new, such as `web/.gpg-id (new)`, remove it with `pass git rm web/.gpg-id` and commit. Then take away that person's access to the repository. `pass git show --stat <commit>` lists what else they changed.

## Weak and old passwords: health

```console
$ passclip health
Checking 4 entries. GPG can be slow if your key has a passphrase.
3 of 4 entries need attention

  weak    old/forum     common password  passclip passwd -g old/forum
  weak    web/gmail     common password  passclip passwd -g web/gmail
  weak    web/helpdesk  common password  passclip passwd -g web/helpdesk
  reused  web/gmail, web/helpdesk        passclip passwd -g <each>

  Last backup    never                        passclip backup
  Recipients     unchanged
  Old passwords  none unchanged for 2+ years
```

`weak` is an estimate from the length, the kinds of characters and a list of common passwords. It does not check whether a password has leaked. `unreadable` entries could not be opened. The exit code is 0 even if entries need attention.

`health` opens every entry. With a passphrase on the key, that took 0.37 seconds for each entry on the test machine, so 200 entries take over a minute.

`--old` lists the entries that have not changed for two years or more. It goes by the dates in the git history and opens nothing, so it is quick.

## CSV files: import, export

### import

```console
$ passclip import export.csv --dry-run
Dry run: export.csv
  ! Git Lab renamed to work/git_lab-2
  -> work/git_lab
  -> work/git_lab-2

Left out, because they have no password: A note

Columns that were not imported: favourite

Would import 2 entries.
```

`--dry-run` only shows what would happen. It works without a store. Without it, the entries are saved.

The first line of the file has to name the columns. Name, folder or vault, username, email, password, URL, notes and one-time code secrets are read. The column names used by 1Password, Proton Pass, Bitwarden, LastPass and browsers are known. This was tested with made-up files in those formats, so compare the result with your own export before you delete it.

Every other column with something in it is named, and so is every row that has neither a password nor a one-time code. Save what you need from those yourself.

What changes on the way:

- Names become lower case, and characters such as spaces become `_`. The folder `Work/Dev` becomes `work-dev`.
- A second entry with the same name gets `-2`.
- A line in the notes such as `PIN: 1` becomes a field. If Passclip uses that name itself, as in `username: old`, the line gets `- ` in front and stays a note.

If entries exist already, they are listed and you are asked before they are replaced. `--force` skips the question. `undo` brings the old ones back, but does not remove entries that the import added.

If you import a file again, the first entry with a name replaces the one in the store. The ones with a number are matched by username, email and URL. Without any of these, a changed entry gets a new number.

### export

```console
$ passclip export > all.csv
This will write 4 entries in readable form. Anyone who opens the file can read your passwords.
For an encrypted copy, use 'passclip backup' instead.
Export readable passwords? [y/N]: y
Exported 4 entries.
Delete the file when you no longer need it: it is not encrypted.
```

Only you can open the file (mode 0600), but it is not encrypted. `--yes` skips the question.

`export` refuses to write to the terminal, into the store, onto the end of a file that is not empty (`>>`), or together with the messages (`2>&1`).

To keep the CSV encrypted on the disk:

```bash
passclip export --yes | gpg -c > export.csv.gpg
gpg -d export.csv.gpg | passclip import
```

If you import an export again, entries keep their names and fields. The exceptions:

- Names that `add` would refuse are changed, and the import says so.
- The part of a name that is not UTF-8 is replaced, and the export says so.
- The secret of a one-time code in a field called `totp` or `otpauth` comes back as `otp`.
- If a field is there twice, one of the two may become a note.

### The short forms < and >

`passclip < export.csv` imports and `passclip > all.csv` exports. The short form of `import` cannot ask, so it stops if entries would be replaced. For a pipe, write `passclip import` or `passclip export`.

## Settings: config

```console
$ passclip config
Passclip Config
  clip_timeout             45                           Seconds before clipboard is cleared
  default_password_length  20                           Default length for generated passwords
  pass_dir                 /home/alice/.password-store  Path to your password store
Config file: /home/alice/.config/passclip/config.json
$ passclip config clip_timeout 30
Set clip_timeout = 30
$ passclip config clip_timeout
clip_timeout = 30
```

`clip_timeout` is at least 1 and `default_password_length` at least 8.

`pass_dir` is where the store is. If you never set it, Passclip uses `$PASSWORD_STORE_DIR` as `pass` does, or `~/.password-store`. If you set it, it wins over the variable, and `pass` itself does not know about it. Before you use `pass` directly, run `export PASSWORD_STORE_DIR=<that folder>`.

## Scripts: run, and working without a terminal

### run

`passclip run <entry> -- <command>` starts the command with the fields of the entry as variables:

```console
$ passclip run web/github -- sh -c 'echo "user is $PASS_USERNAME"'
Injecting: PASS_PASSWORD, PASS_USERNAME, PASS_URL, PASS_OTP
Running: sh -c echo "user is $PASS_USERNAME"
user is alice
```

The variable is `PASS_` and the name of the field in capitals, with `_` for `-`: `api-key` becomes `PASS_API_KEY`. `PASS_OTP` is the secret, not a code. The first two lines go to stderr.

The command, everything it starts and other programs running as you can read the variables while it runs. Do not pass them on as arguments, because every user of the machine can see those.

`run` exits with the status of the command. It is 127 if the command does not exist, 126 if it cannot be started, and 128 plus the number if a signal ended it.

### Without a terminal

Results go to stdout. Messages, questions and errors go to stderr.

```bash
password=$(passclip cat web/github --field password)
code=$(passclip otp web/github --print)
```

Without a terminal, Passclip never waits for an answer. A command that would have to ask exits with 2 and names the option to use, if there is one. If several entries match, they are listed and the exit code is 1.

`otp` searches, also in a script. If `web/github` is gone but `web/github-work` exists, it prints the code of that one. `cat` never does this.

| Exit code | |
|---|---|
| 0 | done |
| 1 | failed, not found, or cancelled |
| 2 | wrong usage, or a question without a terminal |
| 130 | Ctrl-C |

### help

```console
$ passclip help
usage: passclip <words>        copy a password (-u username, -o code, -s details)
       passclip <command> ...

Look      ls  find  cat
Change    add  edit  passwd  mv  cp  rm  undo
Codes     otp
Keep      backup  restore  sync  health
Set up    setup  import  export  config
Scripts   run

passclip help <command> explains one.
```

`passclip help mv` explains one command, and `passclip --version` prints the version.

## Files and variables

| Path | |
|---|---|
| `~/.password-store` | the store, in the format of `pass` |
| `~/.config/passclip/config.json` | your settings, once you change one |
| `~/.config/passclip/state.json` | the keys you accepted, and when and where the last backup was written |
| `~/.config/passclip/undo` | the encrypted copies for `undo` |

| Variable | |
|---|---|
| `PASSWORD_STORE_DIR` | the store, if `pass_dir` is not set |
| `EDITOR` | the editor for `edit --editor` |
| `NO_COLOR` | turns colours off |
| `PASSWORD_STORE_SIGNING_KEY` | `pass` then only saves where the `.gpg-id` is signed by this key. `setup --check` reports a signature that cannot be confirmed |

## Problems

Start with `passclip setup --check`.

### GPG does not ask for the passphrase, or fails at once

Add this to your shell profile and open a new terminal:

```bash
export GPG_TTY=$(tty)
```

If the agent hangs, `gpgconf --kill gpg-agent` ends it. GPG starts a new one when it needs it.

### Nothing is copied

Install `wl-clipboard` on Wayland or `xclip` on X11. Over SSH there is usually no clipboard. Use `passclip cat <name> --field password` there, which prints the password.

### passclip: command not found

After an installation with `pipx`, run `pipx ensurepath` and open a new terminal.

### A command from version 1.5 is gone

Type it anyway. Passclip prints what replaced it:

```console
$ passclip get web/github
get: removed; use 'passclip cat'.
```

The [changelog](changelog.md) has the full list.

### An entry is larger than 10 MB

Passclip does not open or save it. `pass show` does.
