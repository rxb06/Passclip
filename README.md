# Passclip

[![PyPI](https://img.shields.io/pypi/v/passclip?color=blue)](https://pypi.org/project/passclip/)
[![CI](https://github.com/rxb06/Passclip/actions/workflows/ci.yml/badge.svg)](https://github.com/rxb06/Passclip/actions/workflows/ci.yml)
[![License](https://img.shields.io/github/license/rxb06/Passclip)](https://github.com/rxb06/Passclip/blob/main/LICENSE)

Passclip is a command line for the password manager [`pass`](https://www.passwordstore.org/). You type part of a name, and it copies the password. It also makes one-time codes, undoes changes, writes backups, and imports and exports CSV files. `pass` and GPG do the encryption.

I wrote it for myself and share it in case it is useful to you. There is no promise of support, and nobody has audited it. It is tested on Linux. There is code for macOS, but it has not been tried on a Mac.

## Install

You need Python 3.11 or later, `pass`, GPG and git, and on Linux `wl-clipboard` (Wayland) or `xclip` (X11).

```bash
sudo apt install pass gnupg git wl-clipboard pipx         # Debian, Ubuntu
sudo pacman -S pass gnupg git wl-clipboard python-pipx    # Arch
brew install pass gnupg git pipx                          # macOS

pipx install passclip
passclip setup
```

If the shell does not find `passclip`, run `pipx ensurepath` and open a new terminal. `setup` creates a GPG key and a store if you have none. If you already use `pass`, it works with the store you have.

## Use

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

Later, part of the name is enough. Press `u` for the username and `o` for the one-time code:

```console
$ passclip git
web/github: password copied, clears in 45s
  u username   o OTP   s details   Enter done
```

These are the commands:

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

## Make a backup

If you lose your GPG key or its passphrase, you lose your passwords. `passclip backup` writes one encrypted file with your entries and, if you agree, the key. Keep it on another disk or machine. To get everything back you need the file, its passphrase and the passphrase of your key.

## Read more

- [Manual](https://github.com/rxb06/Passclip/blob/main/docs/manual.md)
- [Tab completion and other integration](https://github.com/rxb06/Passclip/blob/main/docs/integration.md)
- [Security](https://github.com/rxb06/Passclip/blob/main/SECURITY.md)
- [Changelog](https://github.com/rxb06/Passclip/blob/main/docs/changelog.md), with the steps for an upgrade from 1.5
- [Contributing](https://github.com/rxb06/Passclip/blob/main/CONTRIBUTING.md)
- [Disclaimer](https://github.com/rxb06/Passclip/blob/main/docs/disclaimer.md)

License: [GPL 3.0](https://github.com/rxb06/Passclip/blob/main/LICENSE)
