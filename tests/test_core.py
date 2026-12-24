"""Settings, entries, passwords, names, one-time codes, output, search and questions."""

import base64
import json
import random
import time
from unittest.mock import patch

import pytest

import passclip
from passclip import (
    DEFAULT_CONFIG,
    _sanitize_entry_path,
    format_entry,
    generate_password,
    get_all_entries,
    load_config,
    parse_entry,
    password_strength,
    save_config,
    strength_bar,
    validate_entry_name,
)

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------


class TestLoadConfig:
    """Config loading, validation, and persistence."""

    def test_defaults_when_no_file(self, tmp_path):
        fake_path = tmp_path / "nonexistent" / "config.json"
        with patch("passclip.CONFIG_PATH", fake_path):
            cfg = load_config()
        assert cfg == DEFAULT_CONFIG

    def test_merges_with_defaults(self, tmp_path):
        cfg_path = tmp_path / "config.json"
        cfg_path.write_text(json.dumps({"clip_timeout": 99}))
        with patch("passclip.CONFIG_PATH", cfg_path):
            cfg = load_config()
        assert cfg["clip_timeout"] == 99
        assert cfg["default_password_length"] == DEFAULT_CONFIG["default_password_length"]

    def test_resets_negative_clip_timeout(self, tmp_path):
        cfg_path = tmp_path / "config.json"
        cfg_path.write_text(json.dumps({"clip_timeout": -5}))
        with patch("passclip.CONFIG_PATH", cfg_path):
            cfg = load_config()
        assert cfg["clip_timeout"] == DEFAULT_CONFIG["clip_timeout"]

    def test_resets_zero_clip_timeout(self, tmp_path):
        cfg_path = tmp_path / "config.json"
        cfg_path.write_text(json.dumps({"clip_timeout": 0}))
        with patch("passclip.CONFIG_PATH", cfg_path):
            cfg = load_config()
        assert cfg["clip_timeout"] == DEFAULT_CONFIG["clip_timeout"]

    def test_resets_short_password_length(self, tmp_path):
        cfg_path = tmp_path / "config.json"
        cfg_path.write_text(json.dumps({"default_password_length": 3}))
        with patch("passclip.CONFIG_PATH", cfg_path):
            cfg = load_config()
        assert cfg["default_password_length"] == DEFAULT_CONFIG["default_password_length"]

    def test_accepts_valid_config(self, tmp_path):
        cfg_path = tmp_path / "config.json"
        cfg_path.write_text(
            json.dumps(
                {
                    "clip_timeout": 60,
                    "default_password_length": 24,
                }
            )
        )
        with patch("passclip.CONFIG_PATH", cfg_path):
            cfg = load_config()
        assert cfg["clip_timeout"] == 60
        assert cfg["default_password_length"] == 24

    def test_corrupt_json_returns_defaults(self, tmp_path):
        cfg_path = tmp_path / "config.json"
        cfg_path.write_text("{not valid json!!!")
        with patch("passclip.CONFIG_PATH", cfg_path):
            cfg = load_config()
        assert cfg == DEFAULT_CONFIG

    def test_string_clip_timeout_resets(self, tmp_path):
        cfg_path = tmp_path / "config.json"
        cfg_path.write_text(json.dumps({"clip_timeout": "not_an_int"}))
        with patch("passclip.CONFIG_PATH", cfg_path):
            cfg = load_config()
        assert cfg["clip_timeout"] == DEFAULT_CONFIG["clip_timeout"]

    def test_warns_on_unknown_keys(self, tmp_path, capsys):
        cfg_path = tmp_path / "config.json"
        cfg_path.write_text(json.dumps({"clip_timeout": 30, "typo_key": True}))
        with patch("passclip.CONFIG_PATH", cfg_path):
            cfg = load_config()
        assert cfg["clip_timeout"] == 30
        # The warning says "ignored", so the key must be dropped.
        assert "typo_key" not in cfg
        captured = capsys.readouterr()
        assert captured.out == ""
        assert "unrecognized config key 'typo_key'" in captured.err


class TestSaveConfig:
    """Config persistence and file permissions."""

    def test_roundtrip(self, tmp_path):
        cfg_path = tmp_path / "sub" / "config.json"
        with patch("passclip.CONFIG_PATH", cfg_path):
            save_config({"clip_timeout": 77, "pass_dir": "/tmp/store"})
        data = json.loads(cfg_path.read_text())
        assert data["clip_timeout"] == 77

    def test_file_permissions(self, tmp_path):
        cfg_path = tmp_path / "config.json"
        with patch("passclip.CONFIG_PATH", cfg_path):
            save_config(DEFAULT_CONFIG)
        mode = oct(cfg_path.stat().st_mode & 0o777)
        assert mode == "0o600"


# ---------------------------------------------------------------------------
# Entry parsing
# ---------------------------------------------------------------------------


class TestParseEntry:
    """Parsing pass entries into dicts."""

    def test_password_only(self):
        assert parse_entry("secret123")["password"] == "secret123"

    def test_full_entry(self):
        content = "MyP@ss\nusername: alice\nurl: https://example.com\nnotes: test"
        data = parse_entry(content)
        assert data["password"] == "MyP@ss"
        assert data["username"] == "alice"
        assert data["url"] == "https://example.com"

    def test_empty_content(self):
        data = parse_entry("")
        assert data["password"] == ""

    def test_notes_without_key_value(self):
        content = "secret\nusername: bob\nsome loose text"
        data = parse_entry(content)
        assert "notes" in data
        assert "loose text" in data["notes"]


class TestFormatEntry:
    """Serializing dicts back to pass entry format."""

    def test_roundtrip(self):
        original = "hunter2\nusername: alice\nemail: a@example.com\nurl: https://example.com\n"
        data = parse_entry(original)
        formatted = format_entry(data)
        reparsed = parse_entry(formatted)
        assert reparsed["password"] == "hunter2"
        assert reparsed["username"] == "alice"
        assert reparsed["email"] == "a@example.com"

    def test_password_only(self):
        result = format_entry({"password": "secret"})
        assert result.startswith("secret\n")

    def test_preserves_otp_field(self):
        data = {"password": "pw", "otp": "otpauth://totp/test?secret=ABC"}
        result = format_entry(data)
        assert "otp: otpauth://" in result


# ---------------------------------------------------------------------------
# Password strength
# ---------------------------------------------------------------------------


class TestPasswordStrength:
    """How hard a password is to guess: 0 empty, 1 weak, 2 fair, 4 strong."""

    @staticmethod
    def label(*args):
        score, label, reason = password_strength(*args)
        assert bool(reason) == (score < 2)
        return label

    def test_empty(self):
        assert password_strength("") == (0, "Empty", "no password")

    @pytest.mark.parametrize(
        "password",
        ["Password1!", "Summer2026!!", "P@ssw0rd2024", "hunter2", "a" * 20, "qwertyuiop123A"],
    )
    def test_weak_ones(self, password):
        assert self.label(password) == "Weak"

    def test_name_of_the_entry_is_weak_only_there(self):
        assert self.label("Github2026!", "web/github") == "Weak"
        assert self.label("Github2026!", "web/other") != "Weak"

    def test_words_are_strong(self):
        assert self.label("correct horse battery staple") == "Strong"

    @pytest.mark.parametrize("symbols", [True, False])
    def test_generated_ones_are_strong(self, symbols):
        for unlucky in (
            "ZTTrki8hhcZf0VVb",
            "KKppJIHoIMP33f79",
            "ZKLmnkxhoiYLdE3r",
            "UPCGGGdt1PONNWtz",
        ):
            assert self.label(unlucky) == "Strong"
        # By chance, about one in 100,000 without symbols is only "Fair".
        for _ in range(200):
            assert self.label(generate_password(16, symbols)) != "Weak"

    @pytest.mark.parametrize(
        "password",
        ["dragon", "$unsh1ne99", "Passw0rd!!!", "we1c0me#1", "123dragon", "1Q2W3E4R"]
        + ["p4ssw0rd", "5unshine", "mas7er", "adm!n", "Trustno1!", "SummerSummer2026"]
        # at least one from each line of _COMMON_WORDS
        + ["passwort", "default", "temp", "azerty", "1q2w3e4r5t", "prince", "december", "sunday"]
        + ["shark", "pokemon", "killer", "daniel", "robert", "cookie", "money"],
    )
    def test_common_ones_in_disguise(self, password):
        assert password_strength(password) == (1, "Weak", "common password")

    @pytest.mark.parametrize(
        "password",
        [
            "aB3$" * 6,
            "abcdefghijklmnop",
            "9876543210987",
            "LKJHGFDSApoiuytrewq",
            "1qaz2wsx3edc4rfv",
            "1q2w3e4r5t6y7u8i",
            "AAaaAaaaAAaAaaAa",
        ],
    )
    def test_repeats_and_runs_count_once(self, password):
        assert password_strength(password) == (1, "Weak", "too short or too regular")

    @pytest.mark.parametrize(
        "row",
        ["qwertyuiop", "asdfghjkl", "zxcvbnm", "qwertz", "azerty", "!@#$%^&*()", "1234567890"]
        + ["1qaz", "2wsx", "3edc", "4rfv", "5tgb", "6yhn", "7ujm", "klm", "mlk", "xyz"],
    )
    def test_each_row_counts_as_two_characters(self, row):
        assert passclip._strength_bits(row) == passclip._strength_bits(row[:2])

    @pytest.mark.parametrize(
        ("text", "bits"),
        [("ab", 9.4), ("zz", 9.4), ("90", 6.64), ("p0a", 15.5), ("aaa", 4.7), ("#+", 10.1)],
    )
    def test_what_is_not_a_run(self, text, bits):
        assert passclip._strength_bits(text) == pytest.approx(bits, abs=0.05)

    def test_scores_of_the_bar(self):
        assert password_strength("kzvmwqhtbx") == (2, "Fair", "")
        assert password_strength("kzvmwqhtbxnfrdj") == (4, "Strong", "")

    @pytest.mark.parametrize(
        ("password", "label"),
        # 45 and 70 bits, at 4.70 for each lower-case letter
        [("kzvmwqhtb", "Weak"), ("kzvmwqhtbx", "Fair"), ("kzvmwqhtbxnfrd", "Fair")]
        + [("kzvmwqhtbxnfrdj", "Strong"), ("kV7#mwQ", "Fair"), ("\u5bc6\u7801" * 3, "Weak")],
    )
    def test_where_the_lines_are(self, password, label):
        assert self.label(password) == label

    @pytest.mark.parametrize(
        ("entry", "username", "reason"),
        [
            ("web/marten", "", "contains the name of the entry"),
            ("web/x", "marten", "contains the username"),
            ("web/x", "Marten@example.invalid", "contains the username"),
        ],
    )
    @pytest.mark.parametrize("password", ["kV7#MARTENmwQ2!zz&Xp", "kV7#m@rt3nmwQ2!zz&Xp"])
    def test_own_name_or_username(self, password, entry, username, reason):
        assert password_strength(password, entry, username) == (1, "Weak", reason)

    @pytest.mark.parametrize(
        ("password", "entry", "username"),
        [
            ("kV7#ebaymwQ2!zz&Xp", "web/ebay", ""),
            ("kV7#web3mwQ2!zz&Xp", "web/web3", ""),
            ("kV7#g1t1abmwQ2!zz&Xp", "web/gitlab", ""),
            ("kV7#al@x.yzmwQ2!zz&Xp", "web/x", "al@x.yz"),
        ],
    )
    def test_short_or_disguised_names_count(self, password, entry, username):
        assert self.label(password, entry, username) == "Weak"

    def test_names_that_do_not_count(self):
        password = "kV7#martenmwQ2!zz&Xp"  # credactor:ignore
        for entry, username in (("web/mar", "ten"), ("marten/x", ""), ("web/x", "ten@marten")):
            assert self.label(password, entry, username) == "Strong"

    def test_a_very_long_one_is_quick(self):
        started = time.monotonic()
        password_strength("ab" * 32_000 + "c")
        password_strength("1" * 65_000 + "a")
        password_strength("".join(random.Random(1).choices("abcdefgh", k=65_000)))
        password_strength("".join(chr(33 + i * i % 90) for i in range(65_000)))
        assert time.monotonic() - started < 1


class TestStrengthInDetails:
    """The entry details use the same rating as health."""

    @pytest.mark.parametrize(
        ("entry", "content", "shown"),
        [
            ("web/a", "Password1!\n", "Weak, common password"),
            ("web/marten", "kV7#martenmwQ2!zz&Xp\n", "Weak, contains the name of the entry"),
            ("web/a", "kV7#martenmwQ2!zz&Xp\nusername: marten\n", "Weak, contains the username"),
            ("web/a", "kzvmwqhtbx\n", "Fair"),
            ("web/a", "kV7#martenmwQ2!zz&Xp\n", "Strong"),
        ],
    )
    def test_line(self, entry, content, shown, capsys):
        passclip._print_entry(entry, parse_entry(content), mask_password=True)
        line = capsys.readouterr().out.splitlines()[-1]
        assert line.startswith("  Strength:  ") and line.endswith(f" {shown}")


class TestStrengthBar:
    """Visual strength bar output."""

    def test_min_score(self):
        bar = strength_bar(0)
        assert "█" in bar
        assert "░" in bar

    def test_max_score(self):
        bar = strength_bar(4)
        assert "░" not in bar


# ---------------------------------------------------------------------------
# Password generation
# ---------------------------------------------------------------------------


class TestGeneratePassword:
    """The length and the characters of a generated password."""

    def test_default_length(self):
        pw = generate_password()
        assert len(pw) == 20

    def test_custom_length(self):
        pw = generate_password(length=32)
        assert len(pw) == 32

    def test_minimum_enforced(self):
        pw = generate_password(length=3)
        assert len(pw) == 8  # enforced minimum

    def test_has_variety(self):
        pw = generate_password(length=20, symbols=True)
        assert any(c.islower() for c in pw)
        assert any(c.isupper() for c in pw)
        assert any(c.isdigit() for c in pw)

    def test_no_symbols(self):
        pw = generate_password(length=100, symbols=False)
        import string

        assert all(c in string.ascii_letters + string.digits for c in pw)


# ---------------------------------------------------------------------------
# Names from CSV files
# ---------------------------------------------------------------------------


class TestSanitizeEntryPath:
    """Entry path sanitization for CSV imports."""

    def test_simple(self):
        assert _sanitize_entry_path("Gmail", "email") == "email/gmail"

    def test_no_folder(self):
        assert _sanitize_entry_path("Gmail", "") == "gmail"

    def test_removes_traversal(self):
        result = _sanitize_entry_path("../evil", "folder")
        assert result is None or ".." not in result

    def test_replaces_slashes(self):
        result = _sanitize_entry_path("a/b", "c/d")
        if result:
            # Original slashes replaced with hyphens, only folder separator remains
            assert result.count("/") <= 1

    def test_empty_name_falls_back_to_unnamed(self):
        result = _sanitize_entry_path("", "")
        assert result == "unnamed"

    def test_leading_dot_stripped(self):
        result = _sanitize_entry_path(".hidden", "")
        assert result is not None
        assert not result.startswith(".")

    def test_leading_dash_stripped(self):
        result = _sanitize_entry_path("-rf", "")
        assert result is not None
        assert not result.startswith("-")

    def test_double_dot_folder(self):
        result = _sanitize_entry_path("name", "../../../etc")
        assert result is None or ".." not in result

    def test_shell_metacharacters_folded(self):
        """Metacharacters are folded away, not grounds for dropping the row."""
        result = _sanitize_entry_path("test$(evil)", "")
        assert result is not None
        assert not any(c in result for c in "`$(){}|;&<>!\\")
        assert validate_entry_name(result)[0]

    def test_null_byte_folded(self):
        result = _sanitize_entry_path("test\x00evil", "")
        assert result is not None
        assert "\x00" not in result
        assert validate_entry_name(result)[0]

    def test_very_long_name(self):
        """Extremely long names should be rejected by validate_entry_name."""
        result = _sanitize_entry_path("a" * 300, "")
        assert result is None


# ---------------------------------------------------------------------------
# Links in the store are not listed
# ---------------------------------------------------------------------------


class TestSymlinkExclusion:
    """get_all_entries() skips links and everything behind them."""

    def test_symlink_file_excluded(self, tmp_path):
        """A symlinked .gpg file inside the store should be excluded."""
        store = tmp_path / ".password-store"
        store.mkdir()
        # Real entry
        (store / "real.gpg").write_text("password")
        # Symlink entry pointing outside the store
        outside = tmp_path / "outside.gpg"
        outside.write_text("secret")
        (store / "link.gpg").symlink_to(outside)

        with patch("passclip.CONFIG", {"pass_dir": str(store)}):
            entries = get_all_entries()
        assert "real" in entries
        assert "link" not in entries

    def test_symlink_directory_excluded(self, tmp_path):
        """Entries under a symlinked directory should be excluded."""
        store = tmp_path / ".password-store"
        store.mkdir()
        (store / "real.gpg").write_text("password")
        # External directory with a .gpg file
        ext_dir = tmp_path / "external"
        ext_dir.mkdir()
        (ext_dir / "stolen.gpg").write_text("secret")
        # Symlink directory inside the store
        (store / "linked-dir").symlink_to(ext_dir)

        with patch("passclip.CONFIG", {"pass_dir": str(store)}):
            entries = get_all_entries()
        assert "real" in entries
        assert "linked-dir/stolen" not in entries

    def test_real_entries_not_affected(self, tmp_path):
        """Real (non-symlink) entries in subdirectories should still work."""
        store = tmp_path / ".password-store"
        sub = store / "email"
        sub.mkdir(parents=True)
        (sub / "work.gpg").write_text("password")
        (store / "bank.gpg").write_text("password2")

        with patch("passclip.CONFIG", {"pass_dir": str(store)}):
            entries = get_all_entries()
        assert "email/work" in entries
        assert "bank" in entries


class TestStoreSourcedNames:
    """Entries whose names could be mistaken for CLI flags are not enumerated."""

    def test_leading_dash_entry_excluded(self, tmp_path):
        store = tmp_path / "store"
        store.mkdir()
        (store / "-evil.gpg").write_bytes(b"x")
        (store / "ok.gpg").write_bytes(b"x")
        with patch.dict("passclip.CONFIG", {"pass_dir": str(store)}):
            entries = get_all_entries()
        assert entries == ["ok"]


class TestTotp:
    """RFC 6238 vectors, URI parameter handling, and rejection without leaking seeds."""

    SHA1_SEED = base64.b32encode(b"12345678901234567890").decode("ascii")
    SHA256_SEED = base64.b32encode(b"12345678901234567890123456789012").decode("ascii")
    SHA512_SEED = base64.b32encode(
        b"1234567890123456789012345678901234567890123456789012345678901234"
    ).decode("ascii")

    @pytest.mark.parametrize(
        "now,expected_code,expected_left",
        [
            (59, "94287082", 1),
            (1111111109, "07081804", 1),
            (20000000000, "65353130", 10),
        ],
    )
    def test_rfc6238_sha1_vectors(self, now, expected_code, expected_left):
        uri = f"otpauth://totp/x?secret={self.SHA1_SEED}&digits=8&period=30&algorithm=SHA1"
        assert passclip.totp(uri, now) == (expected_code, expected_left)

    def test_rfc6238_sha256_vector(self):
        uri = f"otpauth://totp/x?secret={self.SHA256_SEED}&digits=8&period=30&algorithm=SHA256"
        assert passclip.totp(uri, 59) == ("46119246", 1)

    def test_rfc6238_sha512_vector(self):
        uri = f"otpauth://totp/x?secret={self.SHA512_SEED}&digits=8&period=30&algorithm=SHA512"
        assert passclip.totp(uri, 59) == ("90693936", 1)

    @pytest.mark.parametrize(
        "uri",
        [
            "steam://BASE32SECRET3232",
            "otpauth://totp/Steam:me?secret=BASE32SECRET3232&issuer=Steam",
            "otpauth://totp/x?secret=BASE32SECRET3232&digits=5&encoder=steam",
            "otpauth://steam/x?secret=BASE32SECRET3232",
        ],
    )
    def test_steam(self, uri):
        assert [passclip.totp(uri, now=t)[0] for t in (0, 30)] == ["2TC8B", "YKKK4"]

    def test_custom_period_and_digits(self):
        uri = f"otpauth://totp/x?secret={self.SHA1_SEED}&period=60&digits=7"
        # RFC 4226 appendix D: counter 1 is 1094287082, so 65 // 60 gives 4287082
        assert passclip.totp(uri, 65) == ("4287082", 55)

    def test_accepts_spaces_lowercase_unpadded_and_80_bit_seed(self):
        code1, left1 = passclip.totp("jbsw y3dp ehpk 3pxp", 59)
        code2, left2 = passclip.totp("JBSWY3DPEHPK3PXP", 59)
        assert (code1, left1) == (code2, left2)
        assert len(code1) == 6 and code1.isdigit()
        assert left1 == 1
        # Unpadded 26-char seed
        code3, _ = passclip.totp("JBSWY3DPEHPK3PXPJBSWY3DPEH", 59)
        assert len(code3) == 6 and code3.isdigit()

    @pytest.mark.parametrize(
        "bad_uri,seed_fragment",
        [
            ("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1", "JBSWY3DPEHPK3PXP"),
            ("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=0", "JBSWY3DPEHPK3PXP"),
            ("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=301", "JBSWY3DPEHPK3PXP"),
            ("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=abc", "JBSWY3DPEHPK3PXP"),
            ("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=5", "JBSWY3DPEHPK3PXP"),
            ("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=9", "JBSWY3DPEHPK3PXP"),
            ("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=MD5", "JBSWY3DPEHPK3PXP"),
            ("otpauth://totp/x?issuer=Acme", "Acme"),
            ("NOT-VALID-BASE32!!", "NOT-VALID-BASE32"),
            ("otpauth://totp/x?secret=%20", "%20"),
        ],
    )
    def test_rejects_invalid_inputs_without_leaking_seed(self, bad_uri, seed_fragment):
        with pytest.raises(ValueError) as exc:
            passclip.totp(bad_uri, 59)
        msg = str(exc.value)
        assert msg
        assert seed_fragment not in msg


@pytest.mark.parametrize("stored", ["JBSWY3DPEHPK", "otpauth://totp/x?secret=JBSWY3DPEHPK"])
def test_short_secret_that_a_website_gave_still_works(stored):
    code, _ = passclip.totp(stored, 59)
    assert len(code) == 6
    # Typed without its address it is more likely to be incomplete.
    assert (passclip._validate_otp_secret(stored) is None) is stored.startswith("otpauth")


@pytest.mark.parametrize("place", ["otpauth: ", "", "site: "])
@pytest.mark.parametrize("key", ["api-key-1", "deadbeef", "abcdefghijklmnop"])
def test_an_api_key_does_not_hide_the_code(place, key):
    uri = "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP"
    data = passclip.parse_entry(f"pw\nsecret: {key}\n{place}{uri}\n")
    assert passclip._extract_otp_secret(data) == uri


@pytest.mark.parametrize("value,found", [("deadbeef", "deadbeef"), ("api-key-1", None)])
def test_a_secret_alone_counts_only_if_codes_come_from_it(value, found):
    assert passclip._extract_otp_secret({"password": "pw", "secret": value}) == found


def test_empty_secret_gives_no_code():
    with pytest.raises(ValueError, match="empty"):
        passclip.totp("  ")


class TestOutputAndClean:
    """out(), say(), colour gating, and clean() control/bidi replacement."""

    def test_out_writes_plain_line_to_stdout(self, capsys):
        passclip.out("hello")
        captured = capsys.readouterr()
        assert captured.out == "hello\n"
        assert captured.err == ""

    def test_say_writes_to_stderr_and_only_colours_tty_without_no_color(self, monkeypatch):
        class FakeStream:
            def __init__(self, tty):
                self._tty = tty
                self.parts = []

            def isatty(self):
                return self._tty

            def write(self, s):
                self.parts.append(s)

        monkeypatch.delenv("NO_COLOR", raising=False)
        tty_err = FakeStream(True)
        monkeypatch.setattr("passclip.sys.stderr", tty_err)
        passclip.say("alert", "red")
        assert "".join(tty_err.parts) == "\033[31malert\033[0m\n"

        pipe_err = FakeStream(False)
        monkeypatch.setattr("passclip.sys.stderr", pipe_err)
        passclip.say("alert", "red")
        assert "".join(pipe_err.parts) == "alert\n"

        monkeypatch.setenv("NO_COLOR", "1")
        tty_no_color = FakeStream(True)
        monkeypatch.setattr("passclip.sys.stderr", tty_no_color)
        passclip.say("alert", "red")
        assert "".join(tty_no_color.parts) == "alert\n"

        monkeypatch.setenv("NO_COLOR", "")
        tty_empty_no_color = FakeStream(True)
        monkeypatch.setattr("passclip.sys.stderr", tty_empty_no_color)
        passclip.say("alert", "red")
        assert "".join(tty_empty_no_color.parts) == "alert\n"

    def test_clean_replaces_c0_del_c1_and_bidi_controls(self):
        controls = (
            [chr(c) for c in range(0x00, 0x20)]
            + ["\x7f"]
            + [chr(c) for c in range(0x80, 0xA0)]
            + [
                "\u061c",
                "\u200e",
                "\u200f",
                "\u202a",
                "\u202b",
                "\u202c",
                "\u202d",
                "\u202e",
                "\u2066",
                "\u2067",
                "\u2068",
                "\u2069",
            ]
        )
        for ch in controls:
            assert passclip.clean(f"a{ch}b") == "a\ufffdb", f"failed to clean U+{ord(ch):04X}"
        assert passclip.clean("normal pässwörd 日本語 []") == "normal pässwörd 日本語 []"


class TestFindMatches:
    """Matching rules: exact full name, exact last part, then all words contained."""

    def test_rule1_exact_full_name_wins_over_substrings(self):
        entries = ["web/git", "web/github", "work/web/git-backup"]
        assert passclip.find_matches(["web/git"], entries) == ["web/git"]

    def test_rule1_exact_case_beats_case_folded_exact(self):
        entries = ["Web/GitHub", "web/github", "web/github-work"]
        assert passclip.find_matches(["web/github"], entries) == ["web/github"]
        assert passclip.find_matches(["Web/GitHub"], entries) == ["Web/GitHub"]

    def test_rule1_case_insensitive_exact_wins_when_unique(self):
        entries = ["Web/GitHub", "web/github-work"]
        assert passclip.find_matches(["web/github"], entries) == ["Web/GitHub"]

    def test_rule1_ambiguous_case_insensitive_exact_falls_through(self):
        entries = ["Web/GitHub", "web/github", "web/github-old"]
        assert passclip.find_matches(["WEB/GITHUB"], entries) == [
            "Web/GitHub",
            "web/github",
            "web/github-old",
        ]

    def test_rule2_exact_last_part_wins_when_unique(self):
        entries = ["web/github", "web/github-work", "other/mygithub"]
        assert passclip.find_matches(["github"], entries) == ["web/github"]
        assert passclip.find_matches(["GITHUB"], entries) == ["web/github"]

    def test_rule2_multiple_exact_last_parts_fall_through_to_rule3(self):
        entries = ["web/github-old", "work/github", "web/github"]
        assert passclip.find_matches(["github"], entries) == [
            "web/github",
            "work/github",
            "web/github-old",
        ]

    def test_rule1_beats_rule2(self):
        entries = ["github", "web/github", "work/github-ci"]
        assert passclip.find_matches(["github"], entries) == ["github"]

    def test_rule3_several_words_any_order_shortest_then_alphabetical(self):
        entries = [
            "work/web/github-enterprise",
            "work/git-b",
            "work/git-a",
            "personal/github",
            "work/git",
        ]
        assert passclip.find_matches(["git", "work"], entries) == [
            "work/git",
            "work/git-a",
            "work/git-b",
            "work/web/github-enterprise",
        ]
        assert passclip.find_matches(["WORK", "GIT"], entries) == [
            "work/git",
            "work/git-a",
            "work/git-b",
            "work/web/github-enterprise",
        ]

    def test_no_match_returns_empty_list(self):
        entries = ["web/github", "web/gmail"]
        assert passclip.find_matches(["gitlab"], entries) == []
        assert passclip.find_matches(["web", "gitlab"], entries) == []


class TestAskCheck:
    """ask(..., check=...) warns in yellow and repeats until valid."""

    def test_warns_cleans_and_repeats_until_valid(self, terminal, capsys):
        answers = iter(["bad", "good"])
        with patch("passclip._read_line", side_effect=lambda *_a: next(answers)):
            got = passclip.ask("Value", check=lambda v: None if v == "good" else "bad\x1b[31m!")
        assert got == "good"
        assert passclip._ERROR_SEEN is False
        err = capsys.readouterr().err
        assert "bad\ufffd[31m!" in err
        assert "\x1b" not in err

    @pytest.mark.parametrize("default", ["", "fallback"])
    def test_empty_with_default_skips_check(self, terminal, default):
        called = []
        with patch("passclip._read_line", side_effect=[""]):
            got = passclip.ask("Value", default=default, check=lambda v: called.append(v) or "no")
        assert got == default
        assert called == []

    def test_empty_without_default_is_checked(self, terminal, capsys):
        answers = iter(["", "ok"])
        with patch("passclip._read_line", side_effect=lambda *_a: next(answers)):
            got = passclip.ask("Value", check=lambda v: None if v else "cannot be empty")
        assert got == "ok"
        assert "cannot be empty" in capsys.readouterr().err
        assert passclip._ERROR_SEEN is False

    def test_secret_passes_secret_flag_and_checks(self, terminal, capsys):
        seen = []
        answers = iter(["wrong-secret", "right-secret"])

        def read_line(label, secret):
            seen.append((label, secret))
            return next(answers)

        with patch("passclip._read_line", side_effect=read_line):
            got = passclip.ask(
                "Secret",
                secret=True,
                check=lambda v: None if v == "right-secret" else "Try again.",
            )
        assert got == "right-secret"
        assert seen == [("Secret: ", True), ("Secret: ", True)]
        err = capsys.readouterr().err
        assert "Try again." in err
        assert "wrong-secret" not in err

    def test_without_terminal_exits_2_without_calling_check(self, capsys):
        called = []
        with (
            patch("passclip._read_line") as read_line,
            pytest.raises(SystemExit) as exc,
        ):
            passclip.ask("Value", "Pass --flag.", check=lambda v: called.append(v) or "no")
        assert exc.value.code == 2
        read_line.assert_not_called()
        assert called == []
        assert "Pass --flag." in capsys.readouterr().err
