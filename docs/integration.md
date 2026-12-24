# Integration

## Tab completion

[`completions/`](../completions) has a script for bash, zsh and fish. The scripts are not part of the pip package, so clone the repository or download the one you need. After an upgrade, get the script again, because `pipx` and `pip` do not update it.

They complete commands, options, and entry names after commands that take one, such as `passclip cat`. The names come from `passclip ls`, so `passclip` has to be in your `PATH`. They were tried on Linux with bash 5.3.9, zsh 5.9 and fish 4.9.3. The bash 3.2 of macOS has not been tried.

Bash, in `~/.bashrc`:

```bash
source /path/to/Passclip/completions/passclip.bash
```

Zsh:

```bash
mkdir -p ~/.zfunc
cp completions/passclip.zsh ~/.zfunc/_passclip
```

and in `~/.zshrc`:

```bash
fpath=(~/.zfunc $fpath)
autoload -Uz compinit && compinit
```

Fish:

```bash
cp completions/passclip.fish ~/.config/fish/completions/
```

## Aliases

```bash
alias pc='passclip'
alias db-staging='passclip run db/staging -- python manage.py dbshell'
```

## Running from a clone

Passclip is one file, so a link is enough:

```bash
git clone https://github.com/rxb06/Passclip.git
cd Passclip
mkdir -p ~/.local/bin
ln -sf "$(pwd)/passclip.py" ~/.local/bin/passclip
```

`~/.local/bin` has to be in your `PATH`.

## Credential scans

Passclip does not look for secrets in your code. [Credactor](https://github.com/rxb06/Credactor), by the same author, does that before each commit or in CI.

With the [pre-commit](https://pre-commit.com/) framework, in `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/rxb06/Credactor
    rev: v2.7.5
    hooks:
      - id: credactor
```

```bash
pip install pre-commit
pre-commit install
```

Without it, save this as `.git/hooks/pre-commit` and make it executable with `chmod +x .git/hooks/pre-commit`:

```bash
#!/usr/bin/env bash
set -euo pipefail

if ! command -v credactor &>/dev/null; then
    echo "credactor is not installed, skipping the credential scan"
    exit 0
fi

credactor --staged
```

In GitHub Actions:

```yaml
credential-scan:
  runs-on: ubuntu-latest
  steps:
    - uses: actions/checkout@v4
    - uses: actions/setup-python@v5
      with:
        python-version: "3.13"
    - run: pip install credactor==2.7.5
    - run: credactor --ci .
```

The build fails if a credential is found. To scan with [Gitleaks](https://github.com/gitleaks/gitleaks) as well, install it in an earlier step and let Credactor judge both results:

```yaml
    - run: gitleaks dir . --exit-code 0 -f json -r "$RUNNER_TEMP/gitleaks.json"
    - run: credactor --ci --from-gitleaks "$RUNNER_TEMP/gitleaks.json" .
```

The Gitleaks report holds the secrets it found in readable form, so keep it outside the checkout.
