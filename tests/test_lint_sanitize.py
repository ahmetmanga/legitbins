from pathlib import Path

from atlas.lint_sanitize import load_denylist, scan_text


def rules(text, denylist=()):
    return [f.rule for f in scan_text(text, list(denylist))]


def test_ip_flagged():
    assert rules("connects to 10.6.1.5 on 443") == ["ip"]


def test_loopback_and_doc_ranges_allowed():
    assert rules("127.0.0.1 0.0.0.0 192.0.2.10 198.51.100.7 203.0.113.9") == []


def test_version_numbers_not_ips():
    assert rules('product_version: "8.12.0" and build 1.2.3.4567') == []


def test_internal_domain():
    assert rules("srv01.corp.example.local") == ["internal-domain"]
    assert rules("intranet.acme.corp") == ["internal-domain"]


def test_public_domain_ok():
    assert rules("https://docs.omnissa.com/") == []


def test_user_path():
    assert rules("C:\\Users\\jdoe\\AppData\\Local") == ["user-path"]
    assert rules("/home/jdoe/.bashrc") == ["user-path"]


def test_user_path_placeholders_ok():
    text = "C:\\Users\\*\\AppData C:\\Users\\Public\\x C:\\Users\\Default\\y /home/*/.profile C:\\Users\\<user>\\z"
    assert rules(text) == []


def test_escaped_user_path_in_yaml_double_quotes():
    assert rules('"C:\\\\Users\\\\jdoe\\\\Desktop"') == ["user-path"]


def test_sid():
    assert rules("S-1-5-21-3623811015-3361044348-30300820-1013") == ["sid"]


def test_email():
    assert rules("contact someone@example.com") == ["email"]


def test_denylist_case_insensitive():
    assert rules("acmebank-app.exe", denylist=["AcmeBank"]) == ["denylist"]


def test_scans_whole_file_text():
    text = (
        "id: x\n"
        "behaviors:\n"
        "  - id: b\n"
        "    sample_events:\n"
        "      - source: sysmon\n"
        "        data: |\n"
        '          {"DestinationIp": "10.20.30.40"}\n'
    )
    findings = scan_text(text, [])
    assert [(f.rule, f.line) for f in findings] == [("ip", 7)]


def test_load_denylist(tmp_path: Path):
    p = tmp_path / "d.txt"
    p.write_text("# comment\n\nAcmeBank\n  srv-prefix-  \n")
    assert load_denylist(p) == ["acmebank", "srv-prefix-"]


def test_url_path_segment_home_is_not_a_user_path():
    text = "  - https://www.example.com/support/home/en-us/product/docs\n"
    assert [f.rule for f in scan_text(text, [])] == []


def test_unix_home_path_still_flagged():
    text = "cmd: 'cat /home/jdoe/.bashrc'\n"
    assert "user-path" in [f.rule for f in scan_text(text, [])]
