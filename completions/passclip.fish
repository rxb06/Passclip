# Fish completion for Passclip
# Copy to ~/.config/fish/completions/passclip.fish

function __passclip_entries
    # U+FFFD stands for a character that is not shown, so the name is not exact.
    command passclip ls 2>/dev/null </dev/null | string match -v '*'\ufffd'*'
end

# No file names, except where a file is meant
complete -c passclip -f

complete -c passclip -n '__fish_use_subcommand' -l help -s h -d 'Show all commands'
complete -c passclip -n '__fish_use_subcommand' -l version -d 'Show the version'
complete -c passclip -n '__fish_use_subcommand' -l user -s u -d 'Copy the username'
complete -c passclip -n '__fish_use_subcommand' -l otp -s o -d 'Copy the one-time code'
complete -c passclip -n '__fish_use_subcommand' -l show -s s -d 'Show details'

complete -c passclip -n '__fish_use_subcommand' -a add -d 'Add an entry'
complete -c passclip -n '__fish_use_subcommand' -a edit -d 'Change one field, or open the editor'
complete -c passclip -n '__fish_use_subcommand' -a passwd -d 'Change or generate a password'
complete -c passclip -n '__fish_use_subcommand' -a mv -d 'Rename or move an entry or folder'
complete -c passclip -n '__fish_use_subcommand' -a cp -d 'Copy an entry, or a folder with -r'
complete -c passclip -n '__fish_use_subcommand' -a rm -d 'Delete an entry, or a folder with -r'
complete -c passclip -n '__fish_use_subcommand' -a undo -d 'Reverse the last change'
complete -c passclip -n '__fish_use_subcommand' -a otp -d 'Copy a one-time code'
complete -c passclip -n '__fish_use_subcommand' -a cat -d 'Print an entry, by its exact name'
complete -c passclip -n '__fish_use_subcommand' -a ls -d 'List names'
complete -c passclip -n '__fish_use_subcommand' -a find -d 'List names'
complete -c passclip -n '__fish_use_subcommand' -a run -d 'Run a command with an entry in its environment'
complete -c passclip -n '__fish_use_subcommand' -a backup -d 'Write all entries to one sealed file'
complete -c passclip -n '__fish_use_subcommand' -a restore -d 'Bring a store back from a backup'
complete -c passclip -n '__fish_use_subcommand' -a health -d 'What to fix first'
complete -c passclip -n '__fish_use_subcommand' -a import -d 'Import from CSV'
complete -c passclip -n '__fish_use_subcommand' -a export -d 'Write all entries as a readable CSV'
complete -c passclip -n '__fish_use_subcommand' -a sync -d 'Exchange changes with the git remote'
complete -c passclip -n '__fish_use_subcommand' -a setup -d 'First run, or find what is wrong'
complete -c passclip -n '__fish_use_subcommand' -a config -d 'Show or change settings'
complete -c passclip -n '__fish_use_subcommand' -a help -d 'Show all commands'

complete -c passclip -n '__fish_seen_subcommand_from cat' -l clip -s c -d 'Copy instead of printing'
complete -c passclip -n '__fish_seen_subcommand_from cat' -l field -s f -x -a 'password username email url otp notes' -d 'Only this field'
complete -c passclip -n '__fish_seen_subcommand_from add' -l raw -d 'Read the entry from stdin'
complete -c passclip -n '__fish_seen_subcommand_from add' -l force -d 'Replace an existing entry'
complete -c passclip -n '__fish_seen_subcommand_from passwd' -l generate -s g -d 'Generate at once'
complete -c passclip -n '__fish_seen_subcommand_from passwd' -l length -x -d 'Password length'
complete -c passclip -n '__fish_seen_subcommand_from passwd' -l no-symbols -s n -d 'Letters and digits only'
complete -c passclip -n '__fish_seen_subcommand_from edit' -l field -x -a 'password username email url otp notes' -d 'Change this field'
complete -c passclip -n '__fish_seen_subcommand_from edit' -l editor -d 'Open the editor'
complete -c passclip -n '__fish_seen_subcommand_from mv' -l force -s f -d 'Replace without confirming'
complete -c passclip -n '__fish_seen_subcommand_from cp' -l recursive -s r -d 'Copy a folder'
complete -c passclip -n '__fish_seen_subcommand_from cp' -l force -s f -d 'Replace without confirming'
complete -c passclip -n '__fish_seen_subcommand_from rm' -l recursive -s r -d 'Delete a folder'
complete -c passclip -n '__fish_seen_subcommand_from rm' -l force -s f -d 'Exact name, no question'
complete -c passclip -n '__fish_seen_subcommand_from undo' -l list -d 'List what can be undone'
complete -c passclip -n '__fish_seen_subcommand_from undo' -l yes -d 'Do not ask'
complete -c passclip -n '__fish_seen_subcommand_from backup' -l with-key -d 'Include the secret key'
complete -c passclip -n '__fish_seen_subcommand_from backup' -l no-key -d 'Leave the secret key out'
complete -c passclip -n '__fish_seen_subcommand_from backup restore' -l passphrase-fd -x -d 'Read the passphrase from this descriptor'
complete -c passclip -n '__fish_seen_subcommand_from restore' -l check -d 'Only look whether the file is good'
complete -c passclip -n '__fish_seen_subcommand_from restore' -l replace -d 'Set an existing store aside'
complete -c passclip -n '__fish_seen_subcommand_from restore' -l yes -d 'Do not ask'
complete -c passclip -n '__fish_seen_subcommand_from health' -l old -d 'List passwords unchanged for 2+ years'
complete -c passclip -n '__fish_seen_subcommand_from otp' -l add -s a -d 'Store an OTP secret'
complete -c passclip -n '__fish_seen_subcommand_from otp' -l print -d 'Print the code'
complete -c passclip -n '__fish_seen_subcommand_from import' -l dry-run -d 'Show what would be imported'
complete -c passclip -n '__fish_seen_subcommand_from import' -l force -d 'Replace existing entries'
complete -c passclip -n '__fish_seen_subcommand_from export' -l yes -d 'Do not ask'
complete -c passclip -n '__fish_seen_subcommand_from setup' -l check -d 'Report problems, change nothing'

complete -c passclip -n '__fish_seen_subcommand_from cat add edit passwd mv cp rm otp' -a '(__passclip_entries)'
complete -c passclip -n '__fish_seen_subcommand_from run; and test (count (commandline -opc)) -eq 2' -a '(__passclip_entries)'
complete -c passclip -n '__fish_seen_subcommand_from run; and test (count (commandline -opc)) -gt 2' -F
complete -c passclip -n '__fish_seen_subcommand_from backup restore import' -F
complete -c passclip -n '__fish_seen_subcommand_from config; and test (count (commandline -opc)) -eq 2' -a 'clip_timeout default_password_length pass_dir'
complete -c passclip -n '__fish_seen_subcommand_from help; and test (count (commandline -opc)) -eq 2' -a 'add backup cat config cp edit export find health help import ls mv otp passwd restore rm run setup sync undo'
