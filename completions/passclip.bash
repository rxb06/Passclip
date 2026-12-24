# Bash completion for Passclip
# Source this file: source completions/passclip.bash

# Entry names can come from someone else through git, so they are only compared
# and quoted. compgen -W would run a command hidden in one.

# Add the words from stdin that start with $1 to COMPREPLY. $2 is how many letters
# of them stay on the line, and $3 the quote that is open there.
_passclip_offer() {
    local word rest out c i special
    case "$3" in
        \') special="[']" ;;
        \") special='["\\$`!]' ;;
        *) special='[]["\\$`!'"'"' *?(){}<>|&;~#^]' ;;
    esac
    while IFS= read -r word; do
        # U+FFFD stands for a character that is not shown, so the name is not exact.
        # [ compares exactly, also under nocasematch.
        [ "${word:0:${#1}}" = "$1" ] && [[ "$word" != *$'\357\277\275'* ]] || continue
        rest="${word:$2}"
        if [[ "$rest" == *$special* ]]; then
            out=
            for ((i = 0; i < ${#rest}; i++)); do
                c="${rest:i:1}"
                case "$3$c" in
                    "''") out+="'\\''" ;;
                    '"!') out+='"\!"' ;;
                    *) [[ "$c" == $special ]] && out+="\\"; out+="$c" ;;
                esac
            done
            rest="$out"
        fi
        # Bash closes the open quote, but not after another one, and takes a quote
        # at the start for the open one.
        [[ -n "$3" && "$line$rest" == *"$3" ]] && rest+="$3"
        [[ -n "$3" && "$rest" == "$3"* ]] && rest="$3$rest"
        COMPREPLY+=("$rest")
    done
}

_passclip() {
    # Split the line up to the cursor the way the shell will. Bash replaces only
    # its last ${#2} letters, which is less than a word after a ':' or a quote.
    local line="${COMP_LINE:0:COMP_POINT}" cur= quote= kept=0 open= target=0 c i
    local IFS=$' \t\n'
    local cut=$((${#line} - ${#2}))
    local -a words=()
    for ((i = 0; i < ${#line}; i++)); do
        ((i == cut)) && kept=${#cur} open="$quote"
        c="${line:i:1}"
        case "$quote$c" in
            "'" | '"') quote="$c" ;;
            "''" | '""') quote= ;;
            "'"*) cur+="$c" ;;
            '"\')
                c="${line:i+1:1}"
                if [[ "$c" == [\"\\\$\`] ]]; then ((i++)); else c="\\"; fi
                cur+="$c"
                ;;
            '"'*) cur+="$c" ;;
            \\) ((i++)); cur+="${line:i:1}" ;;
            [\<\>])
                # What follows is a file. A number or & right before belongs to it.
                cur="${cur%&}"
                [[ "$cur" == *[!0-9]* ]] && words+=("$cur")
                cur= target=1
                ;;
            # Not [[:space:]], which has the wide spaces of names in it.
            [$' \t\n'])
                [[ -n "$cur" ]] && { ((target)) || words+=("$cur"); target=0; }
                cur=
                ;;
            *) cur+="$c" ;;
        esac
    done
    ((i <= cut)) && kept=${#cur} open="$quote"

    COMPREPLY=()
    # Never an entry: its name would decide which file is overwritten.
    ((target)) && { compopt -o default 2>/dev/null; return; }
    local command="${words[1]-}" last="${words[${#words[@]} - 1]-}" options= values=
    local commands="add backup cat config cp edit export find health help import ls mv
                    otp passwd restore rm run setup sync undo"
    case "$command" in
        "") values="$commands" options="--help --version" ;;
        cat) options="--clip --field" ;;
        add) options="--force --raw" ;;
        passwd) options="--generate --length --no-symbols" ;;
        edit) options="--editor --field" ;;
        mv) options="--force" ;;
        cp) options="--force --recursive" ;;
        rm) options="--force --recursive" ;;
        undo) options="--list --yes" ;;
        backup) options="--no-key --passphrase-fd --with-key" ;;
        restore) options="--check --passphrase-fd --replace --yes" ;;
        health) options="--old" ;;
        otp) options="--add --print" ;;
        import) options="--dry-run --force" ;;
        export) options="--yes" ;;
        setup) options="--check" ;;
        config) [[ ${#words[@]} -eq 2 ]] && values="clip_timeout default_password_length pass_dir" ;;
        help) [[ ${#words[@]} -eq 2 ]] && values="$commands" ;;
        run | sync | ls | find) ;;
        *) options="--otp --show --user" ;;
    esac

    case "$command $last" in
        *" --field" | "cat -f") values="password username email url otp notes" options= ;;
        *" --length" | *" --passphrase-fd") return ;;
    esac
    if [[ "$cur" == -* && -n "$options" ]]; then
        values="$options"
    elif [[ -z "$values" ]]; then
        [[ "$command" == run && ${#words[@]} -gt 2 ]] && command=file
        case "$command" in
            cat | passwd | edit | mv | cp | rm | otp | add | run)
                _passclip_offer "$cur" "$kept" "$open" < <(command passclip ls 2>/dev/null </dev/null)
                ;;
            # Bash quotes file names itself.
            backup | restore | import | file) compopt -o default 2>/dev/null ;;
        esac
        return
    fi
    _passclip_offer "$cur" "$kept" "$open" < <(printf '%s\n' $values)
}

complete -F _passclip passclip
complete -F _passclip passclip.py
