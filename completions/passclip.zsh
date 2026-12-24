#compdef passclip passclip.py

# Zsh completion for Passclip
# Copy to a folder in your fpath as _passclip

_passclip_entries() {
    local -a entries
    entries=(${(f)"$(command passclip ls 2>/dev/null </dev/null)"})
    # U+FFFD stands for a character that is not shown, so the name is not exact.
    entries=(${entries:#*$'\uFFFD'*})
    # -a takes the names from the array as they are: no option, no pattern.
    compadd "$@" -a entries
}

_passclip() {
    local -a commands
    commands=(
        'add:Add an entry'
        'edit:Change one field, or open the editor'
        'passwd:Change or generate a password'
        'mv:Rename or move an entry or folder'
        'cp:Copy an entry, or a folder with -r'
        'rm:Delete an entry, or a folder with -r'
        'undo:Reverse the last change'
        'otp:Copy a one-time code'
        'cat:Print an entry, by its exact name'
        'ls:List names'
        'find:List names'
        'run:Run a command with an entry in its environment'
        'backup:Write all entries to one sealed file'
        'restore:Bring a store back from a backup'
        'health:What to fix first'
        'import:Import from CSV'
        'export:Write all entries as a readable CSV'
        'sync:Exchange changes with the git remote'
        'setup:First run, or find what is wrong'
        'config:Show or change settings'
        'help:Show all commands'
    )

    if (( CURRENT == 2 )); then
        if [[ $PREFIX == -* ]]; then
            _arguments '--help[Show all commands]' '--version[Show the version]'
        else
            _describe 'command' commands
        fi
        return
    fi

    # _arguments expects the command in the first place.
    shift words
    (( CURRENT-- ))
    local fields='(password username email url otp notes)'
    case "${words[1]}" in
        cat)
            _arguments '--clip[Copy instead of printing]' "--field[Only this field]:field:$fields" \
                "-f[Only this field]:field:$fields" \
                '1:entry:_passclip_entries'
            ;;
        add)
            _arguments '--raw[Read the entry from stdin]' '--force[Replace an existing entry]' \
                '1:entry:_passclip_entries'
            ;;
        passwd)
            _arguments '--generate[Generate at once]' '-g[Generate at once]' \
                '--length[Password length]:length:' '--no-symbols[Letters and digits only]' \
                '-n[Letters and digits only]' '1:entry:_passclip_entries'
            ;;
        edit)
            _arguments "--field[Change this field]:field:$fields" '--editor[Open the editor]' \
                '1:entry:_passclip_entries'
            ;;
        mv)
            _arguments '--force[Replace without confirming]' '-f[Replace without confirming]' \
                '1:entry:_passclip_entries' '2:entry:_passclip_entries'
            ;;
        cp)
            _arguments '--recursive[Copy a folder]' '-r[Copy a folder]' \
                '--force[Replace without confirming]' '-f[Replace without confirming]' \
                '1:entry:_passclip_entries' '2:entry:_passclip_entries'
            ;;
        rm)
            _arguments '--recursive[Delete a folder]' '-r[Delete a folder]' \
                '--force[Exact name, no question]' '-f[Exact name, no question]' \
                '1:entry:_passclip_entries'
            ;;
        undo)
            _arguments '--list[List what can be undone]' '--yes[Do not ask]'
            ;;
        backup)
            _arguments '--with-key[Include the secret key]' '--no-key[Leave the secret key out]' \
                '--passphrase-fd[Read the passphrase from this descriptor]:number:' '1:file:_files'
            ;;
        restore)
            _arguments '--check[Only look whether the file is good]' \
                '--replace[Set an existing store aside]' '--yes[Do not ask]' \
                '--passphrase-fd[Read the passphrase from this descriptor]:number:' '1:file:_files'
            ;;
        health)
            _arguments '--old[List passwords unchanged for 2+ years]'
            ;;
        otp)
            _arguments '--add[Store an OTP secret]' '--print[Print the code]' \
                '1:entry:_passclip_entries'
            ;;
        run)
            _arguments '1:entry:_passclip_entries' '*:file:_files'
            ;;
        import)
            _arguments '--dry-run[Show what would be imported]' '--force[Replace existing entries]' \
                '1:file:_files'
            ;;
        export)
            _arguments '--yes[Do not ask]'
            ;;
        setup)
            _arguments '--check[Report problems, change nothing]'
            ;;
        config)
            _arguments '1:key:(clip_timeout default_password_length pass_dir)'
            ;;
        help)
            (( CURRENT == 2 )) && _describe 'command' commands
            ;;
        sync | ls | find) ;;
        *)
            _arguments '-u[Copy the username]' '-o[Copy the one-time code]' '-s[Show details]'
            ;;
    esac
}

_passclip "$@"
