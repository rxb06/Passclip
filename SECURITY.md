# Security

## Supported versions

| Version | Supported |
|---|---|
| 1.6.x | Yes |
| older | No |

Only the latest release gets fixes.

## Reporting a vulnerability

Please report it privately: open the **Security** tab of the repository and choose **Report a vulnerability**. Do not open a public issue.

Include the steps to reproduce it, the output of `passclip --version`, your operating system and your Python version. Leave out real passwords.

One person maintains Passclip in their spare time, so there is no fixed time for an answer. I reply as soon as I can and work on serious problems first. You are credited in the release notes, unless you prefer not to be.

## What pass and GPG do

They encrypt and decrypt the entries and the backup file, and ask for the passphrase of your key. Passclip never sees that passphrase. The `.gpg-id` files in the store decide which keys an entry is encrypted to.

## What Passclip does

### Changed keys

Passclip remembers the keys you accepted. If a `.gpg-id` changes, for example through `sync`, it saves nothing until you accept the change in `passclip setup`. The first time, it names the keys that are not yours. You can still read, delete and back up entries.

### Files that make git run commands

Someone who can push to your store could hide a git repository with settings of its own in a folder. `sync` refuses such files, no command changes a store that has them, and git is told to ignore them. The last part needs git 2.38 or later.

### Names and values

Entry names that lead out of the store are rejected. Entries that are links are not listed, read or written. Control characters from entries, names and other programs are replaced before they are shown. `cat --field` prints the value unchanged, for scripts.

### Other programs

They are started without a shell. Passwords go to them through pipes. `run` is the exception: it puts an entry into the environment of the command you name.

### Clipboard

A copied value is cleared after 45 seconds (`clip_timeout`) if it is still there, or if the clipboard cannot be read. One-time codes are cleared shortly after they expire. On Wayland a copied value is marked as sensitive, if your version of `wl-clipboard` can do that.

### Undo copies

They are encrypted, and only you can open the folder. Nothing readable is written when you edit, replace or delete an entry. `passclip edit --editor` runs `pass edit`, which gives your editor a temporary file, in memory (`/dev/shm`) where the system has it.

### Backups

A backup is encrypted with AES-256 and a passphrase. It holds the entries, the `.gpg-id` files with their signatures, and your key if you want it. Git hooks, `pass` extensions and links are left out. A new backup is opened and compared before Passclip says it is written. `restore` checks the whole file before it changes anything, and never overwrites a store.

### Exports

Anyone who can open an export can read your passwords. Passclip asks first and sets mode 0600 before the first byte. It refuses to write to a terminal, to the same file as stderr (`2>&1`), onto the end of a file that is not empty, or into the store. Deleting the file afterwards removes its name, but its data may stay on the disk.

## Limits

- Malware running as you can read your clipboard, your screen, the memory of your programs, and your store once GPG has the passphrase.
- Clipboard managers with a history keep a copy that Passclip cannot clear. Some ignore the sensitive mark. Exclude Passclip in their settings, or turn the history off.
- Passclip has not been tried on a Mac. Copied values are not marked as sensitive there, and not on X11 either.
- If passwords and one-time codes are in the same store, whoever opens the store has both. Keep the code for your email account somewhere else.
- Entry names are file names and are not encrypted. Whoever can read the store or its git remote sees where you have accounts. Use a private repository.
- If `PASSWORD_STORE_KEY` is exported, `pass` encrypts to the keys it names and ignores every `.gpg-id`. The check for changed keys cannot see that. Do not set it.
- While `run` is running, the command, everything it starts and other programs running as you can read the variables.
- Python cannot reliably erase a password from memory. It may end up in swap or in a core dump.
- Nobody can recover the passphrase of a backup or of your key.

## Good habits

- Give your GPG key a strong passphrase, and encrypt the disk.
- Keep a backup on another disk or machine, and run `passclip restore --check` on it now and then.
- Run `passclip setup --check` if something looks odd. It also finds the readable copies of deleted entries that version 1.5 left behind, and prints the command to remove them.
