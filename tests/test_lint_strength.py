import pytest

from atlas.lint_strength import check_filter, is_full_path
from atlas.model import Filter


def _f(selection, category="process_creation", product="windows", service=None):
    return Filter(
        logsource={"category": category, "product": product, "service": service},
        selection=selection,
    )


def codes(f):
    return [i.code for i in check_filter(f)]


def test_process_creation_name_only_rejected():
    assert codes(_f({"Image|endswith": "\\nltest.exe"})) == ["missing-anchor"]


def test_process_creation_strong_ok():
    f = _f({
        "Image": "C:\\Windows\\System32\\nltest.exe",
        "ParentImage|endswith": "\\vmware-svi-ga.exe",
        "CommandLine|contains": ["/dsgetdc:", "/pdc"],
    })
    assert codes(f) == []


def test_directory_prefix_alone_rejected():
    assert codes(_f({"Image|startswith": "C:\\ProgramData\\Foo\\"})) == ["missing-anchor"]


def test_full_path_alone_rejected():
    assert codes(_f({"Image": "C:\\Program Files\\Foo\\foo.exe"})) == ["too-few-attributes"]


def test_wildcard_early_rejected():
    f = _f({"Image": "C:\\*\\foo.exe", "CommandLine|contains": "--update"})
    assert codes(f) == ["missing-anchor"]


def test_short_commandline_does_not_count():
    f = _f({"Image": "C:\\Program Files\\Foo\\foo.exe", "CommandLine|contains": "-q"})
    assert codes(f) == ["too-few-attributes"]


def test_wmi_consumer_ok():
    f = _f(
        {
            "Name": "DellCommandPowerManagerAlertEventConsumer",
            "Destination|contains": "\\Dell\\CommandPowerManager\\",
        },
        category="wmi_event",
    )
    assert codes(f) == []


def test_wmi_name_with_modifier_rejected():
    f = _f({"Name|contains": "Dell", "Destination|contains": "\\Dell\\"}, category="wmi_event")
    assert codes(f) == ["missing-anchor"]


def test_file_event_needs_image():
    f = _f(
        {"TargetFilename": "C:\\ProgramData\\Tenable\\Nessus Agent\\nss3.dll"},
        category="file_event",
    )
    # without the writer's full path anyone can drop the same file
    assert codes(f) == ["missing-anchor"]


def test_file_event_ok():
    f = _f(
        {
            "TargetFilename|startswith": "C:\\ProgramData\\Tenable\\Nessus Agent\\",
            "Image": "C:\\Program Files\\Tenable\\Nessus Agent\\nessusd.exe",
        },
        category="file_event",
    )
    # the full path of the writer anchors; the directory prefix is the second attribute
    assert codes(f) == []


def test_registry_ok():
    f = _f(
        {
            "TargetObject": "HKLM\\SOFTWARE\\Clients\\StartMenuInternet\\Google Chrome\\shell\\open\\command\\(Default)",
            "Image": "C:\\Program Files\\Google\\Chrome\\Application\\*\\Installer\\setup.exe",
        },
        category="registry_set",
    )
    assert codes(f) == []


def test_process_access_ok():
    f = _f(
        {
            "SourceImage": "C:\\Program Files\\CyberArk\\Endpoint Privilege Manager\\Agent\\vf_agent.exe",
            "TargetImage": "C:\\Windows\\System32\\lsass.exe",
        },
        category="process_access",
    )
    assert codes(f) == []


def test_network_destination_alone_rejected():
    f = _f({"DestinationPort": 53}, category="network_connection")
    assert codes(f) == ["missing-anchor"]


def test_service_creation_ok():
    f = _f(
        {"ServiceName": "Tenable Nessus Agent", "ImagePath": "C:\\Program Files\\Tenable\\Nessus Agent\\nessus-service.exe"},
        category=None,
        service="system",
    )
    assert codes(f) == []


def test_linux_file_event_ok():
    f = _f(
        {"TargetFilename|startswith": "/etc/update-motd.d/", "Image": "/usr/bin/dpkg"},
        category="file_event",
        product="linux",
    )
    # the full path of the writer anchors; the directory prefix is the second attribute
    assert codes(f) == []


def test_unknown_category():
    assert codes(_f({"Device": "\\foo"}, category="raw_access_thread")) == ["no-strength-rule"]


@pytest.mark.parametrize(
    "value, mods, expected",
    [
        ("C:\\Program Files\\X\\a.exe", [], True),
        ("C:\\Program Files\\*\\a.exe", [], True),
        ("C:\\*\\a.exe", [], False),
        ("\\a.exe", ["endswith"], False),
        ("C:\\Program Files\\X\\a.exe", ["contains"], False),
        ("C:\\Program Files\\X\\", ["startswith"], False),
        ("%ProgramFiles%\\X\\a.exe", [], True),
        ("\\Device\\HarddiskVolume3\\Windows\\a.exe", [], True),
        ("/usr/bin/dpkg", [], True),
        ("nltest.exe", [], False),
        ("C:\\Windows\\*", [], False),
        ("C:\\Program Files\\Avira\\Antivirus\\", [], False),
        ("C:\\Program Files\\X\\a*.exe", [], False),
    ],
)
def test_is_full_path(value, mods, expected):
    assert is_full_path(value, mods) is expected


def test_create_remote_thread_strong_ok():
    f = _f({
        "SourceImage": "C:\\Program Files (x86)\\Citrix\\ICA Client\\appprotection.exe",
        "TargetImage|endswith": ["\\notepad.exe", "\\spoolsv.exe"],
    }, category="create_remote_thread")
    assert codes(f) == []


def test_create_remote_thread_source_name_only_rejected():
    f = _f({"SourceImage|endswith": "\\appprotection.exe", "TargetImage|endswith": "\\notepad.exe"},
           category="create_remote_thread")
    assert codes(f) == ["missing-anchor"]


@pytest.mark.parametrize("category, selection", [
    ("registry_set", {"Image": "C:\\Windows\\System32\\msiexec.exe", "TargetObject|endswith": "\\SAVService\\(Default)"}),
    ("file_event", {"Image": "C:\\Program Files\\Vendor\\agent.exe", "TargetFilename|endswith": ".dll"}),
    ("image_load", {"Image": "C:\\Program Files\\Vendor\\agent.exe", "ImageLoaded|endswith": "\\clr.dll"}),
    ("pipe_created", {"Image": "C:\\Program Files\\Vendor\\agent.exe", "PipeName|startswith": "\\vendor_"}),
    ("create_stream_hash", {"Image": "C:\\Program Files\\Vendor\\agent.exe", "TargetFilename|endswith": ":Zone.Identifier"}),
    ("file_access", {"Image": "C:\\Program Files\\Vendor\\agent.exe", "FileName|endswith": "\\Login Data"}),
])
def test_actor_full_path_anchors(category, selection):
    assert codes(_f(selection, category=category)) == []


@pytest.mark.parametrize("category, selection", [
    ("registry_set", {"Image|endswith": "\\msiexec.exe", "TargetObject|endswith": "\\x"}),
    ("pipe_created", {"Image|endswith": "\\agent.exe", "PipeName": "\\vendor"}),
    ("file_event", {"Image": "C:\\Program Files\\Vendor\\agent.exe"}),
])
def test_actor_anchor_still_needs_full_path_and_second_attribute(category, selection):
    assert codes(_f(selection, category=category)) in (["missing-anchor"], ["too-few-attributes"])


# --- review fixes: actor required, registry keys and values must be specific -----------

def test_registry_without_actor_rejected():
    # any user-level process can write the same Run value; the writer must be pinned
    f = _f({
        "TargetObject": "HKU\\*\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\OneDrive",
        "Details|contains": "\\Microsoft\\OneDrive\\OneDrive.exe",
    }, category="registry_set")
    assert codes(f) == ["missing-anchor"]


def test_file_event_without_actor_rejected():
    f = _f({
        "TargetFilename": "C:\\ProgramData\\Vendor\\a.dll",
        "TargetFilename|endswith": ".dll",
    }, category="file_event")
    assert codes(f) == ["missing-anchor"]


def test_registry_details_contains_does_not_count():
    f = _f({
        "Image": "C:\\Program Files\\Vendor\\agent.exe",
        "Details|contains": "\\Vendor\\",
    }, category="registry_set")
    assert codes(f) == ["too-few-attributes"]


def test_registry_details_startswith_full_path_counts():
    f = _f({
        "Image": "C:\\Program Files\\Vendor\\agent.exe",
        "Details|startswith": "\"C:\\Program Files\\Vendor\\agent.exe\"",
    }, category="registry_set")
    assert codes(f) == []


@pytest.mark.parametrize("key", ["HKU\\*", "HKLM\\*", "HKLM\\*\\Run"])
def test_wildcard_registry_key_does_not_count(key):
    f = _f({"Image": "C:\\Program Files\\Vendor\\agent.exe", "TargetObject": key}, category="registry_set")
    assert codes(f) == ["too-few-attributes"]


def test_user_sid_wildcard_registry_key_counts():
    f = _f({
        "Image": "C:\\Program Files\\Vendor\\agent.exe",
        "TargetObject": "HKU\\*\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\Vendor",
    }, category="registry_set")
    assert codes(f) == []


def test_wildcard_actor_and_pipe_rejected():
    f = _f({"Image": "C:\\Windows\\*", "PipeName": "*"}, category="pipe_created")
    assert codes(f) == ["missing-anchor"]
