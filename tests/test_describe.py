from atlas.describe import action, facts


def test_registry_write_names_process_and_key():
    sel = {"Image": ["C:\\Program Files\\Amazon\\EC2Launch\\EC2Launch.exe",
                     "C:\\Program Files (x86)\\Amazon\\EC2Launch\\EC2Launch.exe"],
           "TargetObject|endswith": "\\Control Panel\\Desktop\\Wallpaper"}
    assert action("registry_set", sel) == "EC2Launch.exe writes the registry value …\\Control Panel\\Desktop\\Wallpaper"


def test_network_connection_lists_hosts_and_trims_extras():
    sel = {"Image": "C:\\Program Files\\Dropbox\\Client\\Dropbox.exe", "Initiated": "true",
           "DestinationHostname|endswith": [".dropbox.com", ".dropboxapi.com", ".dropbox-dns.com", ".db.tt"]}
    assert action("network_connection", sel) == "Dropbox.exe connects to *.dropbox.com, *.dropboxapi.com and 2 more"


def test_network_connection_by_port():
    sel = {"Image": "C:\\x\\a.exe", "DestinationPort": 3389, "Initiated": "true"}
    assert action("network_connection", sel) == "a.exe connects out on port 3389"


def test_dns_query():
    sel = {"Image": "C:\\x\\Notion.exe", "QueryName|endswith": ".notion.so"}
    assert action("dns_query", sel) == "Notion.exe looks up *.notion.so"


def test_process_creation_parent_child_and_command_line():
    assert action("process_creation", {"ParentImage": "C:\\a\\p.exe", "Image": "C:\\Windows\\System32\\cmd.exe"}) == "p.exe starts cmd.exe"
    assert action("process_creation", {"ParentImage": "C:\\a\\p.exe", "CommandLine|contains": "--scan"}) == \
        "p.exe starts a process with --scan on its command line"


def test_access_thread_load_file_delete():
    assert action("process_access", {"SourceImage": "C:\\a\\s.exe", "TargetImage|endswith": "\\lsass.exe"}) == "s.exe opens lsass.exe"
    assert action("create_remote_thread", {"SourceImage": "C:\\a\\s.exe", "TargetImage": "C:\\b\\t.exe"}) == "s.exe starts a thread in t.exe"
    assert action("image_load", {"Image": "C:\\a\\i.exe", "ImageLoaded": "C:\\a\\x.dll"}) == "i.exe loads x.dll"
    assert action("file_event", {"Image": "C:\\a\\w.exe", "TargetFilename|contains": "\\Temp\\"}) == "w.exe writes files under …\\Temp\\…"
    assert action("registry_delete", {"Image": "C:\\a\\w.exe", "TargetObject|contains": "\\Run\\"}) == \
        "w.exe deletes the registry value …\\Run\\…"


def test_facts_group_fields_by_role():
    sel = {"ParentImage": "C:\\a\\p.exe", "Image": ["C:\\a\\c.exe", "C:\\b\\c.exe"],
           "TargetObject|contains": "\\Run\\", "Details": "x", "Initiated": "true"}
    assert facts(sel) == [("Parent", ["C:\\a\\p.exe"]), ("Process", ["C:\\a\\c.exe", "C:\\b\\c.exe"]),
                          ("Registry", ["…\\Run\\…"]), ("Value data", ["x"])]


def test_host_contains_is_shown_plain_and_ports_plural():
    sel = {"Image": "C:\\a\\msedge.exe", "DestinationHostname|contains": "api.telegram.org"}
    assert action("network_connection", sel) == "msedge.exe connects to api.telegram.org"
    sel = {"Image": "C:\\a\\AvastSvc.exe", "DestinationPort": [5985, 5986]}
    assert action("network_connection", sel) == "AvastSvc.exe connects out on ports 5985 and 5986"


def test_endswith_image_name_has_no_ellipsis():
    sel = {"ParentImage": "C:\\Windows\\System32\\services.exe", "Image|endswith": "\\com.docker.service"}
    assert action("process_creation", sel) == "services.exe starts com.docker.service"
