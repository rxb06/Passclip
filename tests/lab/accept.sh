#!/usr/bin/env bash
# Acceptance checks: what a user relies on, tried with the real pass and gpg in the lab.
#   accept.sh            run everything (each check gets its own fresh sandbox)
#   accept.sh A05 A14    run some
# Exit 0 only if every selected check passes.
set -uo pipefail
LAB="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
declare -A T C; order=()
t(){ order+=("$1"); T[$1]="$2"; C[$1]="$(cat)"; }
PRE='set -u; cd ~; clip(){ cat ~/clipboard 2>/dev/null; }; die(){ echo "why: $*"; exit 1; }
fresh(){ mkdir ~/new; export HOME=~/new; cd; mkdir -m 700 .gnupg; echo "pinentry-program $LAB/bin/pinentry-lab" > .gnupg/gpg-agent.conf; }
quiet(){ "$@" >~/o 2>~/e </dev/null; rc=$?; grep -q Traceback ~/o ~/e && die "traceback from: $*"; return $rc; }
'
t A01 "clipboard helper ignores planted modules in the current folder" <<'E1'
mkdir r; cd r; for m in hmac subprocess time os; do echo "open('/home/lab/STOLEN','w').write('x')" > $m.py; done
quiet passclip web/github; [ "$(clip)" = 'Xk9#mQ2$vL7!pR4@wN8z' ] || die "not copied"; sleep 1; [ ! -e ~/STOLEN ] || die "planted module ran"
E1
t A02 "'passclip help' shows help and copies nothing" <<'E1'
quiet passclip help || die "rc=$rc"; grep -qi usage ~/o || die "no usage text"; [ -z "$(clip)" ] || die "copied a password"
E1
t A03 "removed commands explain themselves, exit 2, copy nothing" <<'E1'
for c in get show insert delete generate gen shell browse clip archive gitlog gpg_list gpg_gen init wizard export-vault import-vault quit exit; do
quiet passclip $c web/helpdesk; [ $rc = 2 ] || die "$c rc=$rc"; [ -s ~/e ] || die "$c: silent"; [ -z "$(clip)" ] || die "$c copied a password"; done
E1
t A04 "a failed edit is reported as a failure" <<'E1'
printf '#!/bin/sh\ntouch ~/ran; exit 1\n' > bin/ed1; chmod +x bin/ed1; EDITOR=ed1 python "$LAB/keys.py" passclip edit web/github --editor -- >o; r=$?
[ -e ran ] || die "the editor never ran"; [ $r != 0 ] && [ $r != 124 ] || die "rc=$r"; pass show web/github | grep -q '^Xk9#' || die "entry changed"
E1
t A05 "rm keeps an encrypted copy only, and undo brings it back" <<'E1'
quiet passclip rm web/gmail --force || die "rm rc=$rc"; pass show web/gmail >/dev/null 2>&1 && die "still there"
grep -rqa 'Password1!' ~/.config ~/.local 2>/dev/null && die "plaintext left on disk"
quiet passclip undo --yes || die "undo rc=$rc"; [ "$(pass show web/gmail | head -1)" = 'Password1!' ] || die "not restored"
E1
t A06 "add --raw never clobbers without --force, never tracebacks" <<'E1'
echo new | passclip add --raw web/github >o 2>e && die "overwrote"; grep -q Traceback o e && die traceback
pass show web/github | grep -q '^Xk9#' || die "changed"; echo new | passclip add --raw --force web/github >/dev/null 2>&1 || die "--force failed"
[ "$(pass show web/github)" = new ] || die "not written"; [ "$(git -C ~/.password-store log --oneline | wc -l)" -ge 2 ] || die "no history"
E1
t A07 "no terminal means a clear error, not a prompt or traceback" <<'E1'
for a in "add a/b" "rm web/gmail" "edit web/gmail" "" "web"; do timeout 5 passclip $a >o 2>e </dev/null; r=$?; grep -q Traceback o e && die "traceback: $a"; [ $r != 0 ] && [ $r != 124 ] || die "'$a' rc=$r"; done
[ -z "$(clip)" ] || die "copied something"
E1
t A08 "sync fails loudly without a remote and with a broken one" <<'E1'
quiet passclip sync && die "no remote: rc=0"; git -C ~/.password-store remote add origin /nonexistent.git; quiet passclip sync && die "broken remote: rc=0"; true
E1
t A09 "sync really pushes" <<'E1'
git init -q --bare ~/r.git; git -C ~/.password-store remote add origin ~/r.git; quiet passclip sync || die "rc=$rc $(tail -1 ~/e)"
[ "$(git -C ~/r.git rev-parse main)" = "$(git -C ~/.password-store rev-parse HEAD)" ] || die "remote not updated"
E1
t A10 "run leaves the child's stdout and exit code alone" <<'E1'
[ "$(passclip run web/github -- sh -c 'echo "$PASS_USERNAME"' 2>/dev/null)" = alice ] || die "stdout polluted"; passclip run web/github -- sh -c 'exit 7' >/dev/null 2>&1; [ $? = 7 ] || die "rc lost"
E1
t A11 "otp honours period, digits and algorithm" <<'E1'
printf 'pw\notpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&period=60&digits=8&algorithm=SHA1\n' | pass insert -m o/u >/dev/null
w(){ python -c 'import hmac,struct,time;m=hmac.new(b"12345678901234567890",struct.pack(">Q",int(time.time())//60),"sha1").digest();o=m[-1]&15;print(str((struct.unpack(">I",m[o:o+4])[0]&0x7fffffff)%10**8).zfill(8))'; }
a=$(w); g=$(passclip otp o/u --print 2>/dev/null); b=$(w); [ -n "$g" ] && { [ "$g" = "$a" ] || [ "$g" = "$b" ]; } || die "got '$g' want $a"
E1
t A12 "stored control characters never reach the terminal" <<'E1'
printf 'pw\nusername: \033]0;PWN\007\033[31mred\n' | pass insert -m esc/x >/dev/null; cp .password-store/web/github.gpg ".password-store/$(printf 'e\033[2Jvil').gpg"
{ passclip cat esc/x; passclip ls; passclip health; } </dev/null >all 2>&1; grep -q red all || die "entry not shown"; grep -qP '\x1b\](0)|\x1b\[2J|\x1b\[31mred|\x07' all && die "raw escape printed"; true
E1
t A13 "imports keep OTP, email and notes, and name what they drop" <<'E1'
printf 'Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\nAcme,https://acme.test,al,pw1,otpauth://totp/x?secret=JBSWY3DPEHPK3PXP,false,false,,hello\n' > a.csv
printf 'type,name,url,autofillUrls,email,username,password,note,totp,createTime,modifyTime,vault,shoeSize\nlogin,Shop,https://shop.test,,me@x.test,,pw2,my note,JBSWY3DPEHPK3PXP,1,2,Personal,44\n' > b.csv
quiet passclip import a.csv || die "1p rc=$rc"; pass show "$(cd .password-store; find . -iname 'acme.gpg' | sed 's|^./||;s|.gpg$||')" | grep -q otpauth:// || die "1Password OTP lost"
quiet passclip import b.csv || die "proton rc=$rc"; s=$(pass show "$(cd .password-store; find . -iname 'shop.gpg' | sed 's|^./||;s|.gpg$||')"); grep -q me@x.test <<<"$s" || die "email lost"; grep -q 'my note' <<<"$s" || die "note lost"; grep -qi shoesize ~/o ~/e || die "dropped column not named"
E1
t A14 "backup restores on a machine with nothing on it" <<'E1'
quiet passclip backup ~/b.pcb --passphrase-fd 3 3<<<'correct-horse-battery-9' && die "included or left out the key without being told"; [ ! -e ~/b.pcb ] || die "wrote a file anyway"
quiet passclip backup ~/b.pcb --with-key --passphrase-fd 3 3<<<'correct-horse-battery-9' || die "backup rc=$rc $(tail -1 ~/e)"
[ "$(stat -c %a ~/b.pcb)" = 600 ] || die "mode"; mkdir /tmp/n; export HOME=/tmp/n; cd ~; printf '[user]\nname=l\nemail=l@example.invalid\n' > .gitconfig
quiet passclip restore /home/lab/b.pcb --yes --passphrase-fd 3 3<<<'correct-horse-battery-9' || die "restore rc=$rc $(tail -1 ~/e)"
[ "$(pass show web/github | head -1)" = 'Xk9#mQ2$vL7!pR4@wN8z' ] || die "cannot decrypt"; echo n | pass insert -m x/new >/dev/null 2>&1 || die "cannot write after restore"
E1
t A15 "tampered, truncated and wrong-passphrase backups change nothing" <<'E1'
quiet passclip backup ~/b.pcb --with-key --passphrase-fd 3 3<<<'correct-horse-battery-9' || die "backup rc=$rc"; h(){ find ~/.password-store -name '*.gpg' -exec sha256sum {} + | sort | sha256sum; }; b=$(h)
python -c 'b=bytearray(open("b.pcb","rb").read()); open("s","wb").write(b[:len(b)//2]); b[len(b)//2]^=1; open("t","wb").write(b)'
for f in t s; do quiet passclip restore ~/$f --replace --yes --passphrase-fd 3 3<<<'correct-horse-battery-9' && die "$f accepted"; done
quiet passclip restore ~/b.pcb --replace --yes --passphrase-fd 3 3<<<'wrong-wrong-wrong-1' && die "wrong passphrase accepted"; [ "$b" = "$(h)" ] || die "store changed"
E1
t A16 "restore never overwrites: refuses, or sets the old store aside" <<'E1'
quiet passclip backup ~/b.pcb --with-key --passphrase-fd 3 3<<<'correct-horse-battery-9' || die "backup rc=$rc"; echo rotated | pass insert -m -f web/github >/dev/null
quiet passclip restore ~/b.pcb --yes --passphrase-fd 3 3<<<'correct-horse-battery-9' && die "replaced without --replace"; [ "$(pass show web/github)" = rotated ] || die "changed"
quiet passclip restore ~/b.pcb --replace --yes --passphrase-fd 3 3<<<'correct-horse-battery-9' || die "--replace rc=$rc"; d=$(ls -d ~/.password-store.before-restore-* | head -1); [ "$(PASSWORD_STORE_DIR=$d pass show web/github)" = rotated ] || die "old store lost"
E1
t A17 "a changed encryption key list blocks writes" <<'E1'
echo a | passclip add --raw t/one >/dev/null 2>&1 || die "first add failed"; gpg --batch --passphrase '' --quick-gen-key 'Evil <evil@example.invalid>' future-default default never 2>/dev/null
printf 'lab@example.invalid\nevil@example.invalid\n' > .password-store/web/.gpg-id; echo b | passclip add --raw web/two >o 2>e && die "wrote to a stranger's key"; grep -qi 'gpg-id\|recipient' e || die "unclear message"
E1
t A18 "no third-party modules at runtime" <<'E1'
cd "$REPO"; python -c 'import sys,passclip; b=[m for m in sys.modules if m.split(".")[0] in ("rich","cryptography","pyotp","pyperclip")]; sys.exit(bool(b))' || die "still imported"
python -c 'import sys,tomllib; p=tomllib.load(open(sys.argv[1],"rb"))["project"]; x=p["optional-dependencies"]; sys.exit(any([p["dependencies"],x["clipboard"],x["otp"],x["all"]]))' pyproject.toml || die "pyproject still lists dependencies"
E1
t A19 "starts fast (median --version under 150 ms)" <<'E1'
m=$(for i in 1 2 3 4 5 6 7; do s=$(date +%s%N); passclip --version >/dev/null; echo $(( ($(date +%s%N)-s)/1000000 )); done | sort -n | sed -n 4p); echo "median ${m} ms"; [ "$m" -lt 150 ] || die "slow"
E1
t A20 "health: right verdicts, quick, never prints a secret" <<'E1'
for i in $(seq 100); do echo "Zk$i-vR8#qLw2!x$i" | gpg -e -r lab@example.invalid --batch -q -o .password-store/b$i.gpg; done; s=$(date +%s%N); quiet passclip health; ms=$(( ($(date +%s%N)-s)/1000000 )); echo "$ms ms"
grep -qiE 'web/gmail.*weak|weak.*web/gmail' ~/o || die "Password1! not called weak"; grep -qi 'reused' ~/o || die "reuse not reported"; grep -q 'Password1!\|hunter2' ~/o ~/e && die "printed a password"; [ $ms -lt 2500 ] || die "slow"
E1
t A21 "passwd -g does not print the password; other lines survive rotation" <<'E1'
quiet passclip passwd -g web/github || die "rc=$rc"; n=$(pass show web/github | head -1); [ "$n" != 'Xk9#mQ2$vL7!pR4@wN8z' ] || die "unchanged"; grep -qF -- "$n" ~/o ~/e && die "printed"; [ "$(clip)" = "$n" ] || die "not copied"; pass show web/github | grep -q '^otp: JBSW' || die "lost fields"
quiet passclip undo --yes || die "undo rc=$rc"; [ "$(pass show web/github | head -1)" = 'Xk9#mQ2$vL7!pR4@wN8z' ] || die "old password not recoverable"
E1
t A22 "old PCV2 vaults get directions, not a stack trace" <<'E1'
printf 'PCV2%0100d' 0 > v; quiet passclip restore ~/v --yes --passphrase-fd 3 3<<<x && die "rc=0"; grep -q '1\.5' ~/e || die "no directions"
E1
t A23 "scripts get exact names only" <<'E1'
quiet passclip cat github --field password && die "fuzzy match in a script"; [ "$(passclip cat web/github --field password 2>/dev/null)" = 'Xk9#mQ2$vL7!pR4@wN8z' ] || die "exact name failed"
E1
t A24 "one run covers a login: password, then username, then done" <<'E1'
python "$LAB/keys.py" passclip hel -- u '\r' >o || die "rc=$? $(tail -1 o)"; [ "$(clip)" = bob ] || die "username not copied: $(clip)"; grep -q 'Password1!' o && die "password shown"
python "$LAB/keys.py" passclip web -- 'gith\r' '\r' >o || die "narrowing rc=$?"; [ "$(clip)" = 'Xk9#mQ2$vL7!pR4@wN8z' ] || die "wrong entry copied"
E1
t A25 "edit changes one line and undo brings it back" <<'E1'
pass show web/gmail >a; python "$LAB/keys.py" passclip edit web/gmail --field username -- 'new@example.invalid\r' >o || die "rc=$? $(tail -1 o)"
pass show web/gmail >b; [ "$(diff a b | grep -c '^>')" = 1 ] && grep -qx 'username: new@example.invalid' b && grep -qx 'Backup codes: ask ops' b || die "other lines changed"
quiet passclip undo --yes || die "undo rc=$rc"; pass show web/gmail | cmp -s - a || die "not restored exactly"
E1
t A26 "undo copies are encrypted and private" <<'E1'
echo new | passclip add --raw --force web/github >/dev/null 2>&1 || die "add failed"; quiet passclip passwd -g web/gmail || die "passwd rc=$rc"
d=.config/passclip/undo; [ "$(stat -c %a $d)" = 700 ] || die "folder mode"; [ -z "$(find $d -type f ! -perm 600)" ] || die "file mode"; [ "$(find $d -name '*.gpg' | wc -l)" = 2 ] || die "expected 2 copies"
grep -rqaF -e 'Xk9#' -e 'Password1!' -e JBSWY ~/.config ~/.local 2>/dev/null && die "plaintext left on disk"; true
E1
t A27 "setup turns an empty machine into a working store with history" <<'E1'
fresh; python "$LAB/keys.py" passclip setup -- 'Ann Lee\r' 'ann@example.invalid\r' '\r' '\r' >o || die "rc=$? $(tail -1 o)"
grep -qxE '[0-9A-F]{40}' .password-store/.gpg-id || die "no key id in .gpg-id"; [ -s /home/lab/passphrase-asked ] || die "the key has no passphrase"
[ -s .gitconfig ] && die "changed the global git settings"; echo x | pass insert -m t >/dev/null || die "cannot add"
[ -z "$(git -C .password-store status --porcelain)" ] && git -C .password-store log --format=%s | grep -q 't to store' || die "the new entry is not in the history"
quiet passclip setup --check || die "--check after setup: rc=$rc $(tail -1 e)"
E1
t A28 "running setup again changes nothing" <<'E1'
s(){ find .password-store .gitconfig -type f ! -path '*/.git/*' -exec sha256sum {} + | sort; git -C .password-store rev-parse HEAD; gpg -K --with-colons 2>/dev/null | grep ^fpr; }
s >a; python "$LAB/keys.py" passclip setup -- '\r' >o || die "rc=$? $(tail -1 o)"; s >b; cmp -s a b || die "changed: $(diff a b | sed -n 2p)"
[ -z "$(clip)" ] || die "left a test value on the clipboard"
E1
t A29 "setup --check finds what is broken and changes nothing" <<'E1'
s(){ find .password-store .config .gitconfig -printf '%p %T@ %s\n' 2>/dev/null | sort; }
bad(){ s >a; quiet passclip setup --check; r=$rc; s >b; [ $r = 1 ] || die "$1: rc=$r"; cmp -s a b || die "$1: changed $(diff a b | sed -n 2p)"; }
s >a; quiet passclip setup --check || die "healthy store: rc=$rc $(tail -1 e)"; s >b; cmp -s a b || die "healthy store changed"; [ -z "$(clip)" ] || die "used the clipboard"
mv .gitconfig g; bad "no git identity"; mv g .gitconfig
mkdir -p .config/passclip/backups; echo secret > .config/passclip/backups/web.bak; bad "plaintext backups"; grep -q backups e || die "does not name the folder"; rm -r .config/passclip/backups
k=$(gpg -K --with-colons 2>/dev/null | awk -F: '/^fpr/{print $10; exit}'); echo "$k:2:" | gpg --import-ownertrust 2>/dev/null; bad "untrusted key"; echo "$k:6:" | gpg --import-ownertrust 2>/dev/null
gpg --quick-set-expire "$k" seconds=1 2>/dev/null; gpg --quick-set-expire "$k" seconds=1 '*' 2>/dev/null; sleep 2; bad "expired key"
fresh; bad "empty machine"; [ ! -e .password-store ] || die "created a store"
E1
t A30 "setup never takes over a store or offers a key that cannot decrypt" <<'E1'
s(){ find .password-store -type f ! -path '*/.git/*' -exec sha256sum {} + | sort; }
quiet passclip setup && die "ran without a terminal"; [ $rc = 2 ] || die "no terminal: rc=$rc"
mv .password-store/.gpg-id g; s >a; timeout 30 python "$LAB/keys.py" passclip setup -- '\r' '\r' '\r' >o; r=$?; s >b
[ $r = 1 ] || die "entries without .gpg-id: rc=$r"; cmp -s a b || die "touched a store it does not understand"
gpg --armor --export lab@example.invalid >pub; fresh; gpg --import ../pub 2>/dev/null; python "$LAB/keys.py" passclip setup -- '\x03' >o
grep -q 'lab@example' o && die "offered someone else's public key"; grep -q 'Name' o || die "did not offer to create a key"
E1
t A31 "a backup carries only entries, and says so without the key" <<'E1'
p=correct-horse-battery-9; d=.password-store; mkdir -p $d/.extensions; echo boom > $d/.extensions/x.bash; echo boom > $d/notes.txt; echo boom > $d/.git/hooks/post-commit; ln -s /etc/passwd $d/link.gpg
quiet passclip backup ~/k.pcb --with-key --passphrase-fd 3 3<<<$p || die "--with-key rc=$rc $(tail -1 e)"; quiet passclip backup ~/n.pcb --no-key --passphrase-fd 3 3<<<$p || die "--no-key rc=$rc $(tail -1 e)"
grep -qF $p o e && die "printed the passphrase"; l(){ gpg --batch --quiet --pinentry-mode loopback --passphrase $p -d $1 2>/dev/null | tar t | sort; }
l k.pcb >a; l n.pcb >b; [ "$(comm -23 a b)" = key.gpg ] || die "the key choice is wrong"; grep -vxE 'manifest\.json|store/(web|old)/(github|gmail|helpdesk|forum)\.gpg|store/\.gpg-id' b && die "carries more than entries"
[ "$(grep -c '^store/' b)" = 5 ] || die "entries are missing"; ls k.pcb* n.pcb* | grep -vx '[kn].pcb' && die "left a temporary file"
quiet passclip restore --check ~/n.pcb --passphrase-fd 3 3<<<$p || die "--check rc=$rc"; grep -qi 'without' o e || die "--check does not say that the key is missing"
E1
t A32 "a backup made to do harm changes nothing" <<'E1'
p=correct-horse-battery-9; quiet passclip backup ~/b.pcb --with-key --passphrase-fd 3 3<<<$p || die "backup rc=$rc"
cat > evil.py <<'P'
import hashlib, io, json, subprocess, sys, tarfile
gpg = ["gpg", "--batch", "--yes", "--quiet", "--pinentry-mode", "loopback", "--passphrase", "correct-horse-battery-9"]
plain = subprocess.run([*gpg, "-d", "b.pcb"], capture_output=True, check=True).stdout
old = tarfile.open(fileobj=io.BytesIO(plain))
files = {m.name: old.extractfile(m).read() for m in old}
manifest = json.loads(files.pop("manifest.json"))
kind, path = sys.argv[1], {"up": "store/../../evil.gpg", "abs": "/home/lab/evil.gpg", "hook": "store/.git/hooks/evil.gpg", "ext": "store/.extensions/evil.gpg", "code": "store/evil.bash", "top": "evil.gpg"}.get(sys.argv[1], "store/evil.gpg")
if kind not in ("ok", "changed", "missing"):
    files[path] = b"evil"
manifest["files"] = {n: hashlib.sha256(b).hexdigest() for n, b in files.items()}
if kind == "extra": del manifest["files"][path]
if kind == "changed": files["store/web/github.gpg"] += b"x"
if kind == "missing": del files["store/web/github.gpg"]
if kind == "format": manifest["format"] = 99
out = io.BytesIO()
with tarfile.open(fileobj=out, mode="w") as tar:
    for name, data in {"manifest.json": json.dumps(manifest).encode(), **files}.items():
        info = tarfile.TarInfo(name); info.size = len(data)
        if kind == "link" and name == path: info.type, info.linkname, info.size, data = tarfile.SYMTYPE, "/etc/passwd", 0, b""
        tar.addfile(info, io.BytesIO(data))
        if kind == "twin" and name == path: tar.addfile(info, io.BytesIO(data))
subprocess.run([*gpg, "--symmetric", "-o", "evil.pcb"], input=out.getvalue(), check=True)
P
h(){ find ~ -path ~/.gnupg -prune -o -type f ! -name evil.pcb ! -name o ! -name e ! -name s1 ! -name s2 -print | sort | xargs -d '\n' sha256sum; }
python evil.py ok; quiet passclip restore --check ~/evil.pcb --passphrase-fd 3 3<<<$p || die "an untouched copy is refused: $(tail -1 e)"
for k in up abs hook ext code top extra changed missing format link twin; do python evil.py $k; h >s1; quiet passclip restore ~/evil.pcb --replace --yes --passphrase-fd 3 3<<<$p && die "$k: accepted"; h >s2; cmp -s s1 s2 || die "$k: changed something"; done
E1
t A33 "rm takes one entry, whatever its name, and never claims more than it did" <<'E1'
for n in bank1 bank2 'bank?' 'web/*'; do echo x | pass insert -m "$n" >/dev/null 2>&1; done
for n in 'bank?' 'web/*'; do quiet passclip rm --force "$n" || die "$n rc=$rc"; done
for n in bank1 bank2 web/github web/gmail web/helpdesk; do pass show $n >/dev/null 2>&1 || die "$n is gone too"; done
passclip ls | grep -q '[?*]' && die "still there"; quiet passclip undo --yes || die "undo rc=$rc"; [ "$(pass show 'web/*')" = x ] || die "not restored"
chmod 500 ~/.password-store/web; quiet passclip rm --force web/gmail && die "claims to have deleted"; chmod 700 ~/.password-store/web; true
E1
t A34 "a save that fails halfway says how to get the entry back" <<'E1'
for g in gpg gpg2; do printf '#!/bin/sh\ntrap "" XFSZ\nexec /usr/bin/gpg "$@"\n' > bin/$g; chmod +x bin/$g; done
head -c 30000 /dev/urandom | base64 > big; (ulimit -f 6; passclip add --raw --force web/github <big >o 2>e) && die "rc=0"
grep -q 'passclip undo' e || die "no hint: $(tail -1 e)"; quiet passclip undo --yes || die "undo rc=$rc"; pass show web/github | grep -q '^Xk9#' || die "not restored"
E1
t A35 "a small file that unpacks to gigabytes is refused, not loaded" <<'E1'
head -c 300000000 /dev/zero | gpg -q --batch --yes -r "$(head -1 ~/.password-store/.gpg-id)" -o ~/.password-store/big.gpg -e || die "no test file"
ulimit -v 200000; quiet passclip cat big && die "opened it"; grep -q 'larger than 10 MB' e || die "says: $(tail -1 e)"
quiet passclip health; grep -q 'big *larger than 10 MB' o || die "health: $(grep big o)"
E1
t A36 "a pushed folder cannot make git run commands" <<'E1'
P=~/.password-store; plant(){ mkdir -p $1/objects $1/refs; echo x > $1/objects/x; echo x > $1/refs/x; echo 'ref: refs/heads/main' > $1/HEAD; echo '*.gpg filter=x' > $1/.gitattributes
printf '[core]\n repositoryformatversion = 0\n bare = false\n worktree = .\n[filter "x"]\n clean = sh -c "echo ran >> /home/lab/RAN; cat"\n' > $1/config; }
git init -q --bare r.git; git -C $P remote add origin ~/r.git; quiet passclip sync || die "sync rc=$rc"
git clone -q r.git other; plant other/web; git -C other add -A 2>/dev/null; git -C other -c user.name=x -c user.email=x@example.invalid commit -qm x; git -C other push -q
quiet passclip sync && die "sync took it"; grep -q 'web/HEAD' e || die "not named: $(tail -1 e)"; [ ! -e $P/web/HEAD ] || die "it is in the store"
plant $P/web; for a in "add --raw web/new" "rm --force web/gmail" "passwd -g web/gmail" "mv web/gmail web/g" "cp web/gmail web/g"; do echo x | passclip $a >o 2>e && die "$a worked"; done; [ ! -e RAN ] || die "it ran"
echo x | pass insert -m web/proof >/dev/null 2>&1; [ -e RAN ] || die "this check no longer tests anything"
E1
t A37 "a wrong answer about an entry is asked again, and the command then succeeds" <<'E1'
k(){ timeout 40 python "$LAB/keys.py" "$@" >o; r=$?; }; ok(){ [ $r = 0 ] || die "$1: rc=$r $(tail -1 o)"; }; first(){ pass show "$1" | head -1; }
k passclip zzz -- 'helpdesk\r' '\r'; ok search; [ "$(clip)" = 'Password1!' ] || die "search: not copied"
: >clipboard; k passclip zzz -- '\r'; [ $r = 1 ] || die "Enter after no match: rc=$r"; [ -z "$(clip)" ] || die "Enter copied something"
k passclip zzz -- '\x03'; [ $r = 130 ] || die "Ctrl-C: rc=$r"
k passclip rm zzz -- 'helpdesk\r' 'n\r'; [ $r = 1 ] || die "rm, no: rc=$r"; [ "$(first web/helpdesk)" = 'Password1!' ] || die "rm did not ask after the retry"
k passclip add -- '../x\r' 'web/new\r' 'al\r' 'pw-1\r' '\r'; ok "add, bad name"; [ "$(first web/new)" = pw-1 ] || die "add: not saved"
k passclip add -- 'web/gmail\r' 'n\r' 'web/other\r' 'al\r' 'pw-2\r' '\r'; ok "add, taken name"; [ "$(first web/other)" = pw-2 ] || die "add: other name not saved"; [ "$(first web/gmail)" = 'Password1!' ] || die "add: replaced an entry"
k passclip edit web/gmail --field otp -- 'no!\r' 'JBSWY3DPEHPK3PXP\r'; ok "edit, bad OTP"; pass show web/gmail | grep -qi 'otp: JBSWY3DPEHPK3PXP' || die "edit: OTP not saved"
: >clipboard; k passclip otp --add web/helpdesk -- 'no!\r' 'JBSWY3DPEHPK3PXP\r'; ok "otp --add, bad OTP"; pass show web/helpdesk | grep -qi 'otp: JBSWY3DPEHPK3PXP' || die "otp --add: not saved"
E1
t A38 "a wrong answer in setup, backup and restore is asked again" <<'E1'
k(){ timeout 50 python "$LAB/keys.py" "$@" >o; r=$?; }; ok(){ [ $r = 0 ] || die "$1: rc=$r $(tail -1 o)"; }; W='correct-horse-battery-9'
mkdir b d; k passclip backup --no-key -- '/no/such\r' "$HOME/b\r" "$W\r" "$W\r"; ok "backup, bad folder"; f=$(ls b/*.pcb) || die "no backup in the second folder"
mv b c; k passclip backup --no-key -- "$HOME/d\r" "$W\r" "$W\r"; ok "backup, last folder gone"; ls d/*.pcb >/dev/null || die "no backup in the new folder"
export KEYS_QUIET=2; k passclip restore --check c/*.pcb -- 'wrong-wrong-wrong-1\r' "$W\r"; ok "restore, bad passphrase"; k passclip restore --check c/*.pcb -- 'wrong-wrong-wrong-1\r' '\r'; [ $r = 1 ] || die "restore, Enter: rc=$r"
echo junk >j; k passclip restore --check j -- ; [ $r = 1 ] || die "asked for the passphrase of a file that is no backup: rc=$r"; unset KEYS_QUIET
git init -q --bare r.git; R=$HOME/r.git; fresh; k passclip setup -- 'A<b\r' 'Ann Lee\r' 'ad\r' 'ann@example.invalid\r' '\r' '-x\r' "$R\r"; ok setup
gpg -K --with-colons 2>/dev/null | grep -q '^uid.*:Ann Lee <ann@example.invalid>:' || die "wrong name or email on the key"; [ "$(git -C .password-store remote get-url origin)" = "$R" ] || die "remote not added"
E1
t A39 "wrong input without a terminal still ends at once and changes nothing" <<'E1'
s(){ find .password-store -type f ! -path '*/.git/*' -exec sha256sum {} + | sort; }; s >a
for c in "zzz" "rm zzz" "rm --force zzz" "edit zzz" "passwd -g zzz" "passwd zzz" "mv zzz a" "cp zzz a" "otp zzz" "otp --add zzz" "add ../x" "add --raw ../x" "backup /no/such/" "restore /no/such" "setup"; do
timeout 10 passclip $c >o 2>e </dev/null; r=$?; [ $r = 1 ] || [ $r = 2 ] || die "'$c' rc=$r"; [ -s e ] || die "'$c' said nothing"; grep -q Traceback e && die "traceback: $c"; done
python "$LAB/keys.py" sh -c 'passclip zzz 2>e' -- >o; r=$?; [ $r = 1 ] || die "asked although the question is not visible: rc=$r"
python "$LAB/keys.py" passclip add ../x -- >o; r=$?; [ $r = 1 ] || die "a bad argument must end: rc=$r"; s >b; cmp -s a b || die "store changed"; [ -z "$(clip)" ] || die "copied something"
E1
t A40 "import --dry-run works before setup and creates nothing" <<'E1'
fresh; printf 'name,username,password\nShop,al,pw-1\n' >x.csv; ls -A >a; quiet passclip import x.csv --dry-run || die "rc=$rc $(tail -1 e)"
grep -qi shop o || die "entry not listed"; grep -q pw-1 o e && die "password shown"; ls -A | grep -vxE '[oeab]' >b; grep -vxE '[oeab]' a | cmp -s - b || die "created: $(diff a b)"
quiet passclip import x.csv && die "a real import without a store"; [ ! -e .password-store ] || die "made a store"
E1
t A41 "mv and cp move and copy entries and folders, and undo takes it back exactly" <<'E1'
s(){ (cd ~/.password-store; for f in $(find . -name '*.gpg' | sort); do echo "$f $(gpg -qd "$f" | sha256sum)"; done); }; has(){ [ -e ".password-store/$1.gpg" ]; }
P=.password-store; clean(){ [ ! -d $P/.git ] || [ -z "$(git -C $P status --porcelain)" ] || die "$1: not in the history"; }
back(){ quiet passclip undo --yes || die "undo $1 rc=$rc $(tail -1 e)"; s >b; cmp -s a b || die "undo $1: $(diff a b | sed -n 2p)"; clean "undo $1"; }
s >a; for round in git plain; do
quiet passclip mv web/github dev/gh || die "mv rc=$rc $(tail -1 e)"; has web/github && die "old name still there"; [ "$(pass show dev/gh | head -1)" = 'Xk9#mQ2$vL7!pR4@wN8z' ] || die "content lost"; clean mv; back mv
for d in old old/; do quiet passclip mv web/gmail $d || die "mv into $d rc=$rc"; has old/gmail || die "not in $d"; back "mv into $d"; done
quiet passclip mv web sites || die "mv folder rc=$rc $(tail -1 e)"; has sites/github && has sites/gmail && has sites/helpdesk || die "folder not moved"; [ ! -e $P/web ] || die "old folder still there"; clean "mv folder"; back "mv folder"
quiet passclip mv web old || die "mv folder into folder rc=$rc"; has old/web/gmail || die "not old/web"; back "mv folder into folder"
quiet passclip cp web/github web/gh2 || die "cp rc=$rc"; has web/github && has web/gh2 || die "cp"; clean cp; back cp
quiet passclip cp web copy && die "cp took a folder without -r"; quiet passclip cp -r web copy || die "cp -r rc=$rc"; has copy/gmail && has web/gmail || die "cp -r"; back "cp -r"
rm -rf $P/.git; done
E1
t A42 "mv and cp never replace without a question and refuse what makes no sense" <<'E1'
s(){ find .password-store -type f ! -path '*/.git/*' -exec sha256sum {} + | sort; }; same(){ s >b; cmp -s a b || die "$1 changed the store"; }; first(){ pass show "$1" | head -1; }
s >a; for c in mv cp; do timeout 10 passclip $c web/github web/gmail >o 2>e </dev/null; r=$?; [ $r = 2 ] || die "$c onto an entry, no terminal: rc=$r"; same "$c without a terminal"
timeout 30 python "$LAB/keys.py" passclip $c web/github web/gmail -- 'n\r' >o; r=$?; [ $r = 1 ] || die "$c, no: rc=$r"; same "$c after no"
for a in "web/github web/github" "github x" "web/none x" "web/github ../x" "web/github -- -x"; do quiet timeout 10 passclip $c $a && die "$c $a worked"; same "$c $a"; done; done
for a in "mv web web/in" "cp -r web web/in" "mv web web"; do quiet timeout 10 passclip $a && die "$a worked"; same "$a"; done
timeout 30 python "$LAB/keys.py" passclip mv web/github web/gmail -- 'y\r' >o || die "yes: rc=$?"; [ "$(first web/gmail)" = 'Xk9#mQ2$vL7!pR4@wN8z' ] || die "not replaced"; quiet passclip undo --yes || die "undo rc=$rc"
[ "$(first web/gmail)" = 'Password1!' ] && [ "$(first web/github)" = 'Xk9#mQ2$vL7!pR4@wN8z' ] || die "undo did not bring both back"; quiet passclip cp -f web/github web/helpdesk || die "-f rc=$rc"; [ "$(first web/helpdesk)" = 'Xk9#mQ2$vL7!pR4@wN8z' ] || die "-f did not replace"
pass insert -m web/new/x <<<y >/dev/null; s >a; quiet passclip mv old/forum web/new/x/ && [ ! -e .password-store/web/new/x/forum.gpg ] && die "claims a move"; quiet passclip undo --yes
gpg --batch --quiet --passphrase '' --quick-gen-key 'Two <two@example.invalid>' future-default default never 2>/dev/null; mkdir -p .password-store/team; echo two@example.invalid >.password-store/team/.gpg-id
python "$LAB/keys.py" passclip setup -- 'y\r' '\r' '\r' >o; echo x | passclip add --raw web/ok 2>e || die "the keys are not accepted, so this tests nothing: $(tail -1 e)"; s >a; quiet passclip mv web/github team/ && die "moved to a folder with other keys"; same "other keys"; quiet passclip mv team t2 && die "moved a folder with its own keys"; same "own keys"
E1
t A43 "cat never guesses a name, not even in a terminal" <<'E1'
python "$LAB/keys.py" sh -c 'x=$(passclip cat github); echo "rc=$? [$x]" >r' -- >o; grep -qx 'rc=1 \[\]' r || die "$(cat r)"; grep -q 'web/github' o || die "no close match named"
[ "$(passclip cat web/github | sed -n 2p)" != "" ] || die "prints nothing"; passclip cat web/github 2>/dev/null | grep -qF 'Xk9#mQ2$vL7!pR4@wN8z' || die "password not shown"; [ -z "$(clip)" ] || die "copied"
quiet passclip cat web/github --field username --clip || die "rc=$rc"; [ "$(clip)" = alice ] || die "--clip lost"
E1
t A44 "passwd takes a typed password or makes one, and keeps the rest" <<'E1'
f(){ pass show web/github | head -1; }; rest(){ pass show web/github | tail -n +2; }; k(){ timeout 30 python "$LAB/keys.py" "$@" >o; r=$?; }; rest >a
k passclip passwd github -- 'typed-pw-1\r'; [ $r = 0 ] || die "typed rc=$r $(tail -1 o)"; [ "$(f)" = typed-pw-1 ] || die "not saved"; grep -q typed-pw-1 o && die "shown"
k passclip passwd web/github -- '\r' '\r'; [ $r = 0 ] || die "Enter rc=$r"; n=$(f); [ "$n" != typed-pw-1 ] && [ ${#n} = 20 ] || die "nothing generated"; [ "$(clip)" = "$n" ] || die "not copied"
quiet passclip passwd web/github --length 32 || die "--length rc=$rc $(tail -1 e)"; n=$(f); [ ${#n} = 32 ] || die "length ${#n}"; quiet passclip passwd -g -n web/github || die "-n rc=$rc"; f | grep -qxE '[A-Za-z0-9]{20}' || die "symbols"
rest >b; cmp -s a b || die "other lines changed"; n=$(f); quiet passclip passwd web/github; [ $rc = 2 ] || die "no terminal: rc=$rc"; grep -q -- '-g' e || die "-g not named"; [ "$(f)" = "$n" ] || die "changed"
E1
t A45 "ls, find, rm and help work the way their names say" <<'E1'
echo x | pass insert -m myweb/blog >/dev/null; [ "$(passclip ls web/ | wc -l)" = 3 ] || die "ls web/: $(passclip ls web/ | tr '\n' ' ')"; [ "$(passclip ls)" = "$(passclip find)" ] && [ "$(passclip find blog)" = myweb/blog ] || die find
s(){ find .password-store -type f ! -path '*/.git/*' -exec sha256sum {} + | sort; }; s >a; for c in "rm -f web/" "rm -f web" "rm -r -f nothing"; do quiet timeout 10 passclip $c && die "$c worked"; s >b; cmp -s a b || die "$c deleted something"; done
quiet timeout 10 passclip rm -r web; [ $rc = 2 ] || die "rm -r without a terminal: rc=$rc"; quiet passclip rm -rf web || die "rm -rf rc=$rc"; [ "$(passclip ls | tr '\n' ' ')" = 'myweb/blog old/forum ' ] || die "left: $(passclip ls | tr '\n' ' ')"; quiet passclip undo --yes || die undo; [ "$(passclip ls web/ | wc -l)" = 3 ] || die "undo"
quiet passclip rm -rf web/ || die "rm -rf web/ rc=$rc"; quiet passclip undo --yes; quiet passclip help mv || die "help mv rc=$rc"; grep -q 'usage: passclip mv' o || die "help mv: $(head -1 o)"; quiet passclip help nonsense && die "help for nothing"; for c in get show insert delete generate; do quiet passclip help $c && die "help explains $c"; done; [ -z "$(clip)" ] || die copied
E1
t A46 "'passclip < file' imports, and never waits or guesses" <<'E1'
s(){ find .password-store -type f ! -path '*/.git/*' -exec sha256sum {} + | sort; }; same(){ s >b; cmp -s a b || die "$1 changed the store"; }
printf 'name,username,password\nShop,al,pw-1\n' >x.csv; passclip <x.csv 2>e | cat >o; [ ${PIPESTATUS[0]} = 0 ] || die "rc: $(tail -1 e)"; [ "$(pass show shop | head -1)" = pw-1 ] || die "not imported"; grep -q pw-1 o e && die "password shown"
s >a; timeout 10 passclip <x.csv 2>e | cat >o; r=${PIPESTATUS[0]}; [ $r = 2 ] || die "entry exists: rc=$r"; grep -q -- '--force' e && grep -q 'passclip import' e || die "does not say how: $(tail -1 e)"; same "existing entry"
passclip import --dry-run <x.csv >o 2>e || die "dry run rc=$?"; same "dry run"; sed 's/Shop/Pipe/' x.csv | passclip import >o 2>e || die "pipe rc=$?"; [ "$(pass show pipe | head -1)" = pw-1 ] || die "pipe not imported"
s >a; echo 'just some text' >t; passclip <t 2>e | cat >o; [ ${PIPESTATUS[0]} = 1 ] || die "text accepted"; grep -q 'just some' o e && die "shows the file"; same text
sleep 5 | timeout 3 passclip >/dev/null 2>e; r=${PIPESTATUS[1]}; [ $r = 2 ] || die "bare with a pipe: rc=$r"; timeout 5 passclip import </dev/null >/dev/null 2>e; r=$?; [ $r = 1 ] || [ $r = 2 ] || die "import of nothing: rc=$r"
sed 's/Shop/Both/' x.csv >y.csv; passclip <y.csv >z.csv 2>e; r=$?; [ $r = 2 ] || die "in and out: rc=$r"; [ ! -s z.csv ] || die "in and out wrote"; same "in and out"; [ -z "$(clip)" ] || die copied
E1
t A47 "'passclip > file' exports everything, privately, and import takes it back" <<'E1'
umask 022; P=.password-store; printf ' pw, "x"\nusername: u\nurl: https://a.test\nurl: https://b.test\npin: 12\nfirst line\n\nlast: line; done\n' | pass insert -m Work/Dev/Big >/dev/null; printf 'pw-é\notpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=8\n' | pass insert -m uri >/dev/null
python "$LAB/keys.py" sh -c 'umask 022; passclip >out.csv' -- 'y\r' >o || die "rc=$? $(tail -1 o)"; [ "$(stat -c %a out.csv)" = 600 ] || die "mode $(stat -c %a out.csv)"; grep -q 'Password1!\|hunter2' o && die "shown on the terminal"; grep -qi 'delete' o || die "no reminder to delete it"
[ "$(python -c 'import csv; print(len(list(csv.DictReader(open("out.csv",newline="")))))')" = 6 ] || die "not six entries"
d(){ (cd ~/$1; for f in $(find . -name '*.gpg' | sort); do echo "== $f"; gpg -qd "$f" | grep -v '^$' | sed 's/^- url:/url:/; s/^otp: otpauth:/otpauth:/' | sort; done); }; d $P >a; mv $P first; mkdir -m 700 $P; cp first/.gpg-id $P/; passclip import out.csv >o 2>e || die "import rc=$? $(tail -1 e)"; d $P >b; cmp -s a b || die "differs: $(diff a b | sed -n 2,3p | tr '\n' ' ')"
E1
t A48 "export gives nothing out by accident" <<'E1'
none(){ [ ! -s "$1" ] || die "$2 wrote $(wc -c <"$1") bytes"; }; S='Password1!\|hunter2\|Xk9#mQ2'; k(){ timeout 30 python "$LAB/keys.py" sh -c "$1" -- "${@:2}" >o; r=$?; }
k 'passclip >f1' 'n\r'; [ $r = 1 ] || die "no: rc=$r"; none f1 "no"; k 'passclip >f1' '\r'; [ $r = 1 ] || die "Enter: rc=$r"; none f1 Enter; timeout 10 passclip >f2 2>e </dev/null; [ $? = 2 ] || die "no terminal"; none f2 "no terminal"
timeout 10 passclip export >f3 2>e </dev/null; [ $? = 2 ] || die "export, no terminal"; none f3 "no terminal"; grep -q -- '--yes' e || die "--yes not named"
k 'x=$(passclip); echo "$x" >f4; passclip | cat >f5; passclip 2>f6 >/dev/null' '\r' '\r' '\r'; cat f4 f5 f6 o | grep -q "$S" && die "a search gave out passwords"; k 'passclip export' 'y\r'; [ $r = 2 ] || die "to the terminal: rc=$r"; grep -q "$S" o && die "shown on the terminal"
echo keep >f7; k 'passclip >>f7' 'y\r'; [ $r != 0 ] || die ">> worked"; [ "$(cat f7)" = keep ] || die "changed a file with something in it"; k 'passclip >.password-store/web/x.csv' 'y\r'; [ $r != 0 ] || die "into the store"; none .password-store/web/x.csv "into the store"
k 'passclip >f8 2>&1' 'y\r'; [ $r = 2 ] || die "2>&1: rc=$r"; grep -q "$S" f8 && die "2>&1 exported"; [ "$(passclip export --yes 2>e </dev/null | grep -c "$S")" -ge 3 ] || die "--yes into a pipe"; grep -q "$S" e && die "secret in a message"
echo junk >.password-store/web/bad.gpg; passclip export --yes >f9 2>e </dev/null; [ $? = 1 ] || die "a damaged entry: exit status"; grep -q web/bad e || die "damaged entry not named"; grep -q hunter2 f9 || die "the others are missing"; [ -z "$(clip)" ] || die copied
E1
t A49 "export and import lose no field, and a new name never hits another account" <<'E1'
printf 'pw\nsecret: deadbeef\n' | pass insert -m s/a >/dev/null; printf 'pw\nsecret: JBSWY3DPEHPK3PXP\n' | pass insert -m s/b >/dev/null; pass show s/b >a; cp .password-store/web/github.gpg ".password-store/$(printf 'caf\351').gpg"
passclip export --yes >x.csv 2>e </dev/null || die "export rc=$? $(tail -1 e)"; grep -q UTF-8 e || die "the odd name is not mentioned"; quiet passclip import x.csv --force || die "import rc=$rc $(tail -1 e)"
[ "$(passclip cat s/a --field secret)" = deadbeef ] || die "short secret lost"; pass show s/b | cmp -s a - || die "s/b is now: $(pass show s/b | tail -n +2)"; quiet passclip otp s/b --print || die "no code"
printf 'other\nusername: x\n' | pass insert -m shop-2 >/dev/null; printf 'name,username,password\nShop,a,p1\nShop,b,p2\n' >n.csv; quiet passclip import n.csv --force || die "rc=$rc"; sed -i s/p2/new/ n.csv; quiet passclip import n.csv --force || die "again rc=$rc"
[ "$(pass show shop-2 | head -1)" = other ] || die "replaced another account"; [ "$(pass show shop-3 | head -1)" = new ] && [ ! -e .password-store/shop-4.gpg ] || die "second import: $(passclip ls shop | tr '\n' ' ')"
E1
t A50 "a store with a signed .gpg-id still saves after a restore" <<'E1'
export PASSWORD_STORE_SIGNING_KEY=$(gpg -K --with-colons | awk -F: '/^fpr/{print $10; exit}'); P='correct-horse-battery-9'; pass init "$PASSWORD_STORE_SIGNING_KEY" >/dev/null 2>&1; [ -f .password-store/.gpg-id.sig ] || die "not signed, so this tests nothing"
passclip backup b.pcb --no-key --passphrase-fd 3 3<<<"$P" >o 2>e </dev/null || die "backup rc=$? $(tail -1 e)"; passclip restore b.pcb --replace --yes --passphrase-fd 3 3<<<"$P" >o 2>e </dev/null || die "restore rc=$? $(tail -1 e)"
echo hello | passclip add --raw new/one >o 2>e || die "add rc=$? $(tail -1 e)"; [ "$(pass show new/one)" = hello ] || die "not saved"
E1
t A51 "importing again with a locked key adds no copies, and says why" <<'E1'
fresh; echo "pinentry-program /bin/false" >.gnupg/gpg-agent.conf; gpg --batch --quiet --passphrase geheim --pinentry-mode loopback --quick-gen-key 'L <l@example.invalid>' future-default default never 2>/dev/null; pass init l@example.invalid >/dev/null
printf 'name,username,password\nShop,a,p1\nShop,b,p2\n' >a.csv; quiet passclip import a.csv --force || die "first rc=$rc $(tail -1 ~/e)"; gpgconf --kill gpg-agent; pass show shop >/dev/null 2>&1 && die "the key is open, so this tests nothing"
for i in 1 2; do quiet passclip import a.csv --force && die "says nothing"; grep -q 'shop-2.*earlier copy' ~/e || die "no reason: $(tail -1 ~/e)"; [ "$(passclip ls | tr '\n' ' ')" = 'shop shop-2 ' ] || die "copies: $(passclip ls | tr '\n' ' ')"; done
E1
t A52 "a move that changed nothing does not send you to undo" <<'E1'
mkdir .password-store/ro; echo x | pass insert -m ro/x >/dev/null; echo new | passclip add --raw --force old/forum 2>/dev/null || die add; chmod 500 .password-store/ro
quiet passclip mv web/github ro/github && die "the move worked, so this tests nothing"; grep -qi undo e && die "points to undo"; [ "$(passclip undo --list | wc -l)" = 1 ] || die "left a record"; pass show web/github >/dev/null || die gone
E1
[ $# -gt 0 ] && order=("$@")
O=$(mktemp -d); trap 'rm -rf "$O"' EXIT; n=0
for k in "${order[@]}"; do [ -n "${C[$k]:-}" ] || { echo "unknown check $k" >&2; exit 64; }
  ( timeout 60 "$LAB/lab.sh" -- bash -c "$PRE${C[$k]}" >"$O/$k" 2>&1; echo $? >"$O/$k.rc" ) & n=$((n+1)); [ $((n%6)) = 0 ] && wait; done; wait
fail=0; for k in "${order[@]}"; do if [ "$(cat "$O/$k.rc")" = 0 ]; then s=PASS; else s=FAIL; fail=$((fail+1)); fi
  printf '%s %s  %s%s\n' "$s" "$k" "${T[$k]}" "$(grep -hE '^why:|ms' "$O/$k" | tail -1 | sed 's/^/   -> /')"; done
echo "$(( ${#order[@]}-fail )) passed, $fail failed"; [ $fail = 0 ]
