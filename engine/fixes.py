"""
fixes.py - corrected-configuration suggestions for every netaudit check, plus a
per-device remediation script builder.

Placeholders in <ANGLE-BRACKETS> must be replaced with site values before use.
Every script is a proposal for review: apply in a maintenance window with
console / out-of-band access available.
"""
from __future__ import annotations

import re
from typing import Callable, Dict, List

# --------------------------------------------------------------------------- #
# Context extraction: pull names out of the finding text
# --------------------------------------------------------------------------- #


def ctx(f) -> Dict[str, object]:
    t, e = f.title, f.evidence
    c: Dict[str, object] = {}
    m = re.search(r"'([^']+)'", t)
    c["name"] = m.group(1) if m else "<NAME>"
    m = re.search(r'interface "([^"]+)"', e)
    c["iface"] = m.group(1) if m else (c["name"] if "interface" in t else "<INTERFACE>")
    m = re.search(r"(line (?:vty|con)[ \d]*\d)", t)
    c["line"] = m.group(1).strip() if m else "line vty 0 15"
    m = re.search(r"policy (\d+)", t)
    c["pid"] = m.group(1) if m else "<POLICY-ID>"
    m = re.search(r"catch-all policy (\d+)", t)
    c["catch"] = m.group(1) if m else "<CATCH-ALL-ID>"
    m = re.search(r"[Bb]ridge (\S+?)(?::|\s|$)", t)
    c["bridge"] = m.group(1) if m else "<BRIDGE>"
    m = re.search(r"community (\S+?):", e)
    c["comm_id"] = m.group(1) if m else "<COMMUNITY-ID>"
    m = re.search(r"(?:IPsec(?: phase[12])? ')([^']+)'", t)
    c["tunnel"] = m.group(1) if m else "<TUNNEL>"
    m = re.search(r"Port mirror '([^']+)'", t)
    c["mirror"] = m.group(1) if m else "<MIRROR>"
    # list after "N port(s): a, b" / "N interface(s): a, b" / plain "a, b"
    body = e.split("): ", 1)[1] if "): " in e else (e.split(": ", 1)[1] if re.match(r"^\d+ \w+\(s\): ", e) else e)
    body = re.sub(r"\s*\(\+\d+ more\)", "", body)
    c["items"] = [x.strip() for x in body.split(",") if x.strip() and " " not in x.strip()] or ["<PORT>"]
    return c


def per(items: List[str], body: str, head: str = "interface {x}") -> str:
    return "\n".join(head.format(x=x) + "\n" + body for x in items)


# --------------------------------------------------------------------------- #
# Cisco IOS / IOS-XE
# --------------------------------------------------------------------------- #
SNMPV3 = ("ip access-list standard SNMP-MGRS\n permit <NMS-IP>\n"
          "snmp-server group NMS v3 priv access SNMP-MGRS\n"
          "snmp-server user nms-ro NMS v3 auth sha <AUTH-PASSWORD> priv aes 128 <PRIV-PASSWORD>")
MGMT_ACL = "ip access-list standard MGMT-HOSTS\n permit <MGMT-SUBNET> <WILDCARD>\n deny any log"

CISCO: Dict[str, Callable[[dict], str]] = {
    "C-AUTH-001": lambda c: "no enable password\nenable algorithm-type scrypt secret <STRONG-PASSWORD>",
    "C-AUTH-002": lambda c: "enable algorithm-type scrypt secret <STRONG-PASSWORD>",
    "C-AUTH-003": lambda c: "enable algorithm-type scrypt secret <STRONG-PASSWORD>",
    "C-AUTH-004": lambda c: (f"! create the replacement before removing, so you keep access\n"
                             f"no username {c['name']}\n"
                             f"username {c['name']} privilege 15 algorithm-type scrypt secret <STRONG-PASSWORD>"),
    "C-AUTH-005": lambda c: f"username {c['name']} privilege 15 algorithm-type scrypt secret <STRONG-PASSWORD>",
    "C-AUTH-006": lambda c: "service password-encryption",
    "C-MGMT-001": lambda c: f"{c['line']}\n transport input ssh",
    "C-MGMT-002": lambda c: f"{c['line']}\n transport input ssh",
    "C-MGMT-003": lambda c: f"{MGMT_ACL}\n{c['line']}\n access-class MGMT-HOSTS in",
    "C-MGMT-004": lambda c: f"{c['line']}\n login local",
    "C-MGMT-005": lambda c: f"{c['line']}\n exec-timeout 10 0",
    "C-MGMT-006": lambda c: "line con 0\n exec-timeout 5 0",
    "C-MGMT-007": lambda c: ("! needs 'hostname' and 'ip domain name' set first\n"
                             "crypto key generate rsa modulus 3072\nip ssh version 2"),
    "C-MGMT-010": lambda c: "no ip http server",
    "C-MGMT-011": lambda c: ("no ip http secure-server\n! or, if the web UI is required:\n"
                             f"! {MGMT_ACL.splitlines()[0]}\n! ip http access-class ipv4 MGMT-HOSTS"),
    "C-AUTH-010": lambda c: ("! keep a local fallback user (username ... secret) before enabling AAA\n"
                             "aaa new-model\ntacacs server TACACS-1\n address ipv4 <TACACS-IP>\n key <SHARED-KEY>\n"
                             "aaa authentication login default group tacacs+ local\n"
                             "aaa authorization exec default group tacacs+ local\n"
                             "aaa accounting exec default start-stop group tacacs+\n"
                             "aaa accounting commands 15 default start-stop group tacacs+"),
    "C-AUTH-011": lambda c: ("aaa accounting exec default start-stop group tacacs+\n"
                             "aaa accounting commands 15 default start-stop group tacacs+"),
    "C-AUTH-012": lambda c: "login block-for 120 attempts 3 within 60",
    "C-AUTH-013": lambda c: "banner login ^C\nAuthorised access only. Activity is logged and monitored.\n^C",
    "C-SNMP-001": lambda c: f"no snmp-server community {c['name']}\n{SNMPV3}",
    "C-SNMP-002": lambda c: "no snmp-server community <RW-COMMUNITY> RW",
    "C-SNMP-003": lambda c: ("ip access-list standard SNMP-MGRS\n permit <NMS-IP>\n"
                             "snmp-server community <COMMUNITY> RO SNMP-MGRS"),
    "C-SNMP-004": lambda c: f"{SNMPV3}\n! then remove each v1/v2c line: no snmp-server community <COMMUNITY>",
    "C-SNMP-005": lambda c: "snmp-server group <GROUP> v3 priv access SNMP-MGRS",
    "C-LOG-001": lambda c: "logging host <SYSLOG-IP>\nlogging trap informational\nlogging source-interface <MGMT-INTERFACE>",
    "C-LOG-002": lambda c: ("service timestamps log datetime msec localtime show-timezone\n"
                            "service timestamps debug datetime msec localtime show-timezone"),
    "C-LOG-003": lambda c: "ntp server <NTP-1>\nntp server <NTP-2>",
    "C-LOG-004": lambda c: ("ntp authentication-key 1 md5 <NTP-KEY>\nntp trusted-key 1\nntp authenticate\n"
                            "ntp server <NTP-1> key 1"),
    "C-LOG-005": lambda c: "login on-failure log\nlogin on-success log",
    "C-SVC-001": lambda c: "no service tcp-small-servers\nno service udp-small-servers",
    "C-SVC-002": lambda c: "no ip finger",
    "C-SVC-003": lambda c: "no service config",
    "C-SVC-004": lambda c: "no cdp run\n! or per untrusted interface: interface <IF> / no cdp enable",
    "C-SVC-005": lambda c: "no ip source-route",
    "C-VPN-001": lambda c: "crypto isakmp policy <N>\n encryption aes 256\n hash sha256\n group 14\n"
                           "! better: migrate the peer to IKEv2 with group 19/20",
    "C-VPN-002": lambda c: "crypto ipsec transform-set <NAME> esp-gcm 256\n mode tunnel",
    "C-VPN-003": lambda c: "crypto ikev2 proposal <NAME>\n encryption aes-gcm-256\n prf sha384\n group 20 19",
    "C-VPN-004": lambda c: "no crypto isakmp key <KEY> address 0.0.0.0 0.0.0.0\n"
                           "crypto isakmp key <KEY> address <PEER-IP>",
    "C-VPN-005": lambda c: "crypto isakmp aggressive-mode disable",
    "C-RTG-001": lambda c: "key chain OSPF-KC\n key 1\n  key-string <KEY>\n  cryptographic-algorithm hmac-sha-256\n"
                           "interface <INTERFACE>\n ip ospf authentication key-chain OSPF-KC",
    "C-RTG-002": lambda c: "router ospf <PID>\n area <AREA> authentication message-digest\n"
                           "interface <INTERFACE>\n ip ospf message-digest-key 1 md5 <KEY>",
    "C-RTG-003": lambda c: "router eigrp <NAME>\n address-family ipv4 unicast autonomous-system <AS>\n"
                           "  af-interface default\n   authentication mode hmac-sha-256 <KEY>",
    "C-RTG-004": lambda c: "router bgp <AS>\n neighbor <IP> password <KEY>\n neighbor <IP> ttl-security hops 1",
    "C-RTG-005": lambda c: "router bgp <AS>\n address-family ipv4\n  neighbor <IP> maximum-prefix <LIMIT> 90 restart 30",
    "C-SVC-006": lambda c: "no service pad",
    "C-SVC-007": lambda c: "no ip bootp server",
    "C-MGMT-012": lambda c: "service tcp-keepalives-in\nservice tcp-keepalives-out",
    "C-LOG-006": lambda c: "archive\n log config\n  logging enable\n  notify syslog contenttype plaintext\n  hidekeys",
    "C-L2-010": lambda c: "vtp mode transparent",
    "C-INT-001": lambda c: per(c["items"], " no ip redirects"),
    "C-INT-002": lambda c: per(c["items"], " no ip unreachables"),
    "C-INT-003": lambda c: per(c["items"], " no ip proxy-arp"),
    "C-L2-001": lambda c: per(c["items"], " switchport mode access\n switchport nonegotiate\n"
                              " switchport access vlan <USER-VLAN>\n"
                              " ! unused port instead: switchport access vlan <PARKING-VLAN> + shutdown"),
    "C-L2-002": lambda c: per(c["items"], " switchport nonegotiate"),
    "C-L2-003": lambda c: "vlan dot1q tag native\n" + per(c["items"], " switchport trunk native vlan <UNUSED-VLAN>"),
    "C-L2-004": lambda c: per(c["items"], " switchport trunk allowed vlan <VLAN-LIST>"),
    "C-L2-005": lambda c: per(c["items"], " switchport access vlan <USER-VLAN>"),
    "C-L2-006": lambda c: per(c["items"], " switchport port-security maximum 2\n"
                              " switchport port-security violation restrict\n"
                              " switchport port-security mac-address sticky\n switchport port-security"),
    "C-L2-007": lambda c: "spanning-tree portfast bpduguard default",
    "C-L2-008": lambda c: ("ip dhcp snooping vlan <USER-VLANS>\nno ip dhcp snooping information option\n"
                           "ip dhcp snooping\ninterface <UPLINK>\n ip dhcp snooping trust"),
    "C-L2-009": lambda c: "ip arp inspection vlan <USER-VLANS>\ninterface <UPLINK>\n ip arp inspection trust",
    "C-WLAN-001": lambda c: (f"dot11 ssid {c['name']}\n authentication open\n"
                             " authentication key-management wpa version 2\n wpa-psk ascii 0 <STRONG-PSK>\n"
                             "interface Dot11Radio0\n encryption mode ciphers aes-ccm"),
    "C-WLAN-002": lambda c: "interface Dot11Radio0\n no encryption key 1\n encryption mode ciphers aes-ccm",
    "C-WLAN-003": lambda c: "interface Dot11Radio0\n encryption mode ciphers aes-ccm",
}

# --------------------------------------------------------------------------- #
# Fortinet FortiOS
# --------------------------------------------------------------------------- #


def _fgt(path: str, edit: str, lines: str) -> str:
    inner = "\n".join("        " + l for l in lines.splitlines())
    return f'config {path}\n    edit "{edit}"\n{inner}\n    next\nend'


def _fgt_unselect(c, protos: str) -> str:
    return _fgt("system interface", c["iface"], f"unselect allowaccess {protos}")


VPN_P1 = "set ike-version 2\nset proposal aes256gcm-prfsha384 aes256-sha256\nset dhgrp 20 19 14"
VPN_P2 = "set proposal aes256gcm aes256-sha256\nset dhgrp 20 19 14\nset pfs enable"

FORTI: Dict[str, Callable[[dict], str]] = {
    "F-MGMT-001": lambda c: _fgt_unselect(c, "telnet"),
    "F-MGMT-002": lambda c: _fgt_unselect(c, "http"),
    "F-MGMT-003": lambda c: _fgt_unselect(c, "https ssh") + "\n# manage via a dedicated mgmt interface or VPN instead",
    "F-MGMT-004": lambda c: _fgt_unselect(c, "snmp"),
    "F-MGMT-005": lambda c: _fgt_unselect(c, "fgfm"),
    "F-MGMT-006": lambda c: _fgt_unselect(c, "ping"),
    "F-AUTH-001": lambda c: _fgt("system admin", c["name"], "set trusthost1 <MGMT-SUBNET> <MASK>"),
    "F-AUTH-002": lambda c: (_fgt("system admin", "<NAMED-ADMIN>",
                                  'set accprofile "super_admin"\nset password <STRONG-PASSWORD>\n'
                                  "set trusthost1 <MGMT-SUBNET> <MASK>")
                             + '\n# log in as the new admin, then:\nconfig system admin\n    delete "admin"\nend'),
    "F-AUTH-003": lambda c: _fgt("system admin", c["name"],
                                 "set two-factor fortitoken\nset fortitoken <TOKEN-SERIAL>\n"
                                 "# lab alternative: set two-factor email / set email-to <ADDRESS>"),
    "F-AUTH-004": lambda c: ("config system password-policy\n    set status enable\n    set apply-to admin-password\n"
                             "    set minimum-length 12\n    set min-upper-case-letter 1\n"
                             "    set min-lower-case-letter 1\n    set min-number 1\n"
                             "    set min-non-alphanumeric 1\nend"),
    "F-AUTH-005": lambda c: "config system global\n    set admintimeout 15\nend",
    "F-AUTH-006": lambda c: "config system global\n    set strong-crypto enable\nend",
    "F-AUTH-007": lambda c: "config system global\n    set admin-https-ssl-versions tlsv1-2 tlsv1-3\nend",
    "F-SNMP-001": lambda c: (f"config system snmp community\n    delete {c['comm_id']}\nend\n"
                             + _fgt("system snmp user", "nms-ro",
                                    "set notify-hosts <NMS-IP>\nset security-level auth-priv\nset auth-proto sha256\n"
                                    "set auth-pwd <AUTH-PASSWORD>\nset priv-proto aes256\nset priv-pwd <PRIV-PASSWORD>")),
    "F-SNMP-002": lambda c: (f"config system snmp community\n    edit {c['comm_id']}\n        config hosts\n"
                             "            edit 1\n                set ip <NMS-IP> 255.255.255.255\n            next\n"
                             "        end\n    next\nend"),
    "F-SNMP-003": lambda c: _fgt("system snmp user", "nms-ro",
                                 "set notify-hosts <NMS-IP>\nset security-level auth-priv\nset auth-proto sha256\n"
                                 "set auth-pwd <AUTH-PASSWORD>\nset priv-proto aes256\nset priv-pwd <PRIV-PASSWORD>"),
    "F-SNMP-004": lambda c: _fgt("system snmp user", c["name"], "set security-level auth-priv\nset priv-proto aes256\n"
                                 "set priv-pwd <PRIV-PASSWORD>"),
    "F-LOG-001": lambda c: ('config log syslogd setting\n    set status enable\n    set server "<SYSLOG-IP>"\n'
                            "    set mode reliable\nend"),
    "F-LOG-002": lambda c: "config system ntp\n    set ntpsync enable\nend",
    "F-POL-001": lambda c: (f"config firewall policy\n    edit {c['pid']}\n"
                            '        set service "<REQUIRED-SERVICE>"   # e.g. HTTPS only\n'
                            '        set srcaddr "<ALLOWED-SOURCES>"\n        set utm-status enable\n'
                            '        set ips-sensor "default"\n        set logtraffic all\n    next\nend'),
    "F-POL-002": lambda c: (f"config firewall policy\n    edit {c['pid']}\n"
                            '        set service "DNS" "HTTP" "HTTPS" "NTP"\n        set utm-status enable\n'
                            '        set webfilter-profile "default"\n        set application-list "default"\n'
                            '        set ips-sensor "default"\n    next\nend'),
    "F-POL-003": lambda c: (f"config firewall policy\n    edit {c['pid']}\n"
                            '        set srcaddr "<SOURCE-OBJECT>"\n        set dstaddr "<DEST-OBJECT>"\n'
                            '        set service "<SERVICE-OBJECTS>"\n    next\nend'),
    "F-POL-004": lambda c: f'config firewall policy\n    edit {c["pid"]}\n        set service "<SERVICE-OBJECTS>"\n    next\nend',
    "F-POL-005": lambda c: f"config firewall policy\n    delete {c['pid']}\nend",
    "F-POL-006": lambda c: f"config firewall policy\n    move {c['pid']} before {c['catch']}\nend",
    "F-POL-007": lambda c: f"config firewall policy\n    edit {c['pid']}\n        set logtraffic all\n    next\nend",
    "F-POL-008": lambda c: (f"config firewall policy\n    edit {c['pid']}\n        set utm-status enable\n"
                            '        set ips-sensor "default"\n    next\nend'),
    "F-VPN-001": lambda c: _fgt("vpn ipsec phase1-interface" if "phase1" in c["_t"] else "vpn ipsec phase2-interface",
                                c["tunnel"], VPN_P1 if "phase1" in c["_t"] else VPN_P2),
    "F-VPN-002": lambda c: _fgt("vpn ipsec phase1-interface" if "phase1" in c["_t"] else "vpn ipsec phase2-interface",
                                c["tunnel"], VPN_P1 if "phase1" in c["_t"] else VPN_P2),
    "F-VPN-003": lambda c: _fgt("vpn ipsec phase1-interface", c["tunnel"], "set dhgrp 20 19 14"),
    "F-VPN-004": lambda c: _fgt("vpn ipsec phase1-interface", c["tunnel"], VPN_P1 + "\n# change the peer to IKEv2 at the same time"),
    "F-VPN-005": lambda c: _fgt("vpn ipsec phase1-interface", c["tunnel"], "set ike-version 2"),
    "F-VPN-006": lambda c: ("config vpn ssl settings\n"
                            '    set source-address "<ALLOWED-SOURCES>"   # restrict who can reach the portal\n'
                            "end\n# preferred: migrate users to IPsec dial-up VPN, then\n"
                            "# config vpn ssl settings / set status disable / end"),
    "F-VPN-007": lambda c: 'config vpn ssl settings\n    set servercert "<CA-SIGNED-CERT>"\nend',
    "F-VPN-008": lambda c: "config vpn ssl settings\n    set ssl-min-proto-ver tls1-2\nend",
    "F-WLAN-001": lambda c: _fgt("wireless-controller vap", "<VAP-NAME>",
                                 "set security wpa2-only-personal   # guest: owe (enhanced open)\n"
                                 "set passphrase <STRONG-PSK>\nset encrypt AES"),
    "F-WLAN-002": lambda c: _fgt("wireless-controller vap", "<VAP-NAME>",
                                 "set security wpa2-only-personal\nset passphrase <STRONG-PSK>\nset encrypt AES"),
    "F-WLAN-003": lambda c: _fgt("wireless-controller vap", "<VAP-NAME>", "set security wpa2-only-personal"),
    "F-WLAN-004": lambda c: _fgt("wireless-controller vap", "<VAP-NAME>", "set encrypt AES"),
}

# --------------------------------------------------------------------------- #
# OPNsense (GUI steps)
# --------------------------------------------------------------------------- #
ADM = "System > Settings > Administration"
OPN: Dict[str, Callable[[dict], str]] = {
    "OPN-MGMT-001": lambda c: f"{ADM}: Protocol = HTTPS; SSL certificate = a trusted cert from System > Trust > Certificates.",
    "OPN-MGMT-002": lambda c: f"{ADM}: Listen Interfaces = LAN (or management VLAN) only. Do this from a LAN session.",
    "OPN-MGMT-003": lambda c: f"{ADM}: untick 'Disable DNS Rebinding Checks'.",
    "OPN-MGMT-004": lambda c: f"{ADM}: untick 'Disable HTTP_REFERER enforcement check'.",
    "OPN-MGMT-005": lambda c: f"{ADM}: Session Timeout = 30.",
    "OPN-MGMT-006": lambda c: f"{ADM}: tick 'Password protect the console menu'.",
    "OPN-SSH-001": lambda c: ("System > Access > Users: create a named admin (group admins) with your public key in "
                              f"'Authorized keys'; test it; then {ADM} > Secure Shell: untick 'Permit root user login'."),
    "OPN-SSH-002": lambda c: f"After key login works: {ADM} > Secure Shell: untick 'Permit password login'.",
    "OPN-SSH-003": lambda c: f"{ADM} > Secure Shell: Listen Interfaces = LAN only.",
    "OPN-AUTH-001": lambda c: ("System > Access > Servers > +: Type 'Local + Timebased One Time Password'. "
                               "System > Access > Users > [user]: generate OTP seed, scan QR. Test in System > Access > "
                               f"Tester (code then password). Then {ADM} > Authentication > Server = the new server."),
    "OPN-AUTH-002": lambda c: "System > Access > Users > +: one named account per administrator in group 'admins'.",
    "OPN-SNMP-001": lambda c: ("Services > Net-SNMP: disable if unused; otherwise replace the community with a long "
                               "random value or use SNMPv3 users. Allow UDP/161 only from the NMS host."),
    "OPN-SNMP-002": lambda c: "Services > Net-SNMP > Users: create SNMPv3 users; remove the v2c community.",
    "OPN-LOG-001": lambda c: "System > Settings > Logging > Remote > +: Transport TLS4 (or UDP4), Hostname <SYSLOG-IP>, Port 6514/514, all applications, level info.",
    "OPN-LOG-002": lambda c: "System > Settings > Logging > Remote: edit destination, Transport = TLS4 (receiver must support TLS).",
    "OPN-LOG-003": lambda c: "Services > Network Time > General: add two or more NTP servers.",
    "OPN-NET-001": lambda c: "Interfaces > [WAN]: tick 'Block private networks' (skip in labs whose WAN is RFC1918).",
    "OPN-NET-002": lambda c: "Interfaces > [WAN]: tick 'Block bogon networks'.",
    "OPN-IDS-001": lambda c: ("Interfaces > Settings: disable CRC/TSO/LRO offload. Services > Intrusion Detection > "
                              "Administration: Enabled, IPS mode, Interfaces = WAN; Download tab: ET Open rulesets, "
                              "Download & Update; Schedule: daily."),
    "OPN-IDS-002": lambda c: "Services > Intrusion Detection > Administration: tick 'IPS mode' once alerts are tuned.",
    "OPN-POL-001": lambda c: f"Firewall > Rules [new], WAN: delete {c['_t'].split(':')[0]}. Publish services with Firewall > NAT port forwards for exact ports only.",
    "OPN-POL-002": lambda c: f"Firewall > Rules [new], WAN: edit {c['_t'].split(':')[0]} - Protocol TCP, Destination port = only the published service (e.g. 443).",
    "OPN-POL-003": lambda c: f"Firewall > Rules [new], WAN: delete {c['_t'].split(':')[0]}. Remote admin via VPN > WireGuard; allow GUI only from the tunnel net.",
    "OPN-POL-004": lambda c: f"Firewall > Rules [new]: edit {c['_t'].split(':')[0]}, tick 'Log packets that are handled by this rule'.",
    "OPN-POL-005": lambda c: f"Firewall > Rules [new]: delete {c['_t'].replace('Disabled ', '').split(' (')[0]} after confirming with its owner.",
    "OPN-POL-006": lambda c: f"Firewall > Rules [new]: move {c['_t'].split(' is shadowed')[0]} above the catch-all rule.",
    "OPN-POL-007": lambda c: ("Firewall > Aliases: RFC1918 (10/8, 172.16/12, 192.168/16) and OUT_ALLOWED ports (53, 80, 123, 443). "
                              "Rules on that interface, in order: pass DNS to This Firewall; block net -> RFC1918 (log); "
                              f"pass net -> any ports OUT_ALLOWED. Then disable and later delete {c['_t'].split(':')[0]}."),
    "OPN-VPN-001": lambda c: "VPN > IPsec > Connections (or VPN > OpenVPN > Instances): use AES-256-GCM / AES-256 + SHA-256, DH/ECP group 19, 20 or 14+.",
    "OPN-VPN-002": lambda c: "VPN > IPsec: change DH groups to 14 minimum (19/20/21 preferred) on both peers.",
}

# --------------------------------------------------------------------------- #
# Open vSwitch (shell commands)
# --------------------------------------------------------------------------- #
OVS: Dict[str, Callable[[dict], str]] = {
    "O-MGMT-001": lambda c: ("sudo ovs-vsctl del-manager\n"
                             "# if 'ovs-appctl -t ovsdb-server ovsdb-server/list-remotes' still shows ptcp:, remove\n"
                             "# --remote=ptcp:... from the ovsdb-server service options and restart it.\n"
                             "# local tooling only: sudo ovs-vsctl set-manager ptcp:6640:127.0.0.1"),
    "O-MGMT-002": lambda c: ("sudo ovs-vsctl set-ssl /etc/openvswitch/sc-privkey.pem /etc/openvswitch/sc-cert.pem "
                             "/etc/openvswitch/cacert.pem\nsudo ovs-vsctl set-manager ssl:<MANAGER-IP>:6640"),
    "O-MGMT-003": lambda c: "# acceptable; prefer the default punix: socket",
    "O-OF-001": lambda c: f"sudo ovs-vsctl del-controller {c['bridge']}\n# or: sudo ovs-vsctl set-controller {c['bridge']} ssl:<CONTROLLER-IP>:6653",
    "O-OF-002": lambda c: ("sudo ovs-vsctl set-ssl /etc/openvswitch/sc-privkey.pem /etc/openvswitch/sc-cert.pem "
                           f"/etc/openvswitch/cacert.pem\nsudo ovs-vsctl set-controller {c['bridge']} ssl:<CONTROLLER-IP>:6653"),
    "O-OF-003": lambda c: (f"# only where a controller or your own flows program the bridge - secure mode adds no default flows\n"
                           f"sudo ovs-vsctl set-fail-mode {c['bridge']} secure"),
    "O-OF-004": lambda c: ("sudo ovs-vsctl del-ssl\nsudo ovs-vsctl set-ssl /etc/openvswitch/sc-privkey.pem "
                           "/etc/openvswitch/sc-cert.pem /etc/openvswitch/cacert.pem"),
    "O-L2-001": lambda c: "\n".join(f"sudo ovs-vsctl set port {p} tag=<VLAN> vlan_mode=access   "
                                    f"# uplink instead: trunks=<VLAN-LIST> vlan_mode=trunk" for p in c["items"]),
    "O-L2-002": lambda c: (f"B={c['bridge']}; P=<VM-PORT>; MAC=<VM-MAC>; IP=<VM-IP>\n"
                           'sudo ovs-ofctl add-flow $B "table=0,priority=200,in_port=$P,dl_src=$MAC,ip,nw_src=$IP,actions=NORMAL"\n'
                           'sudo ovs-ofctl add-flow $B "table=0,priority=200,in_port=$P,dl_src=$MAC,arp,arp_spa=$IP,arp_sha=$MAC,actions=NORMAL"\n'
                           'sudo ovs-ofctl add-flow $B "table=0,priority=150,in_port=$P,dl_src=$MAC,udp,tp_src=68,tp_dst=67,actions=NORMAL"\n'
                           'sudo ovs-ofctl add-flow $B "table=0,priority=100,in_port=$P,actions=drop"\n'
                           "# repeat per VM port; persist via a oneshot systemd unit after ovs-vswitchd"),
    "O-L2-003": lambda c: f"sudo ovs-vsctl set bridge {c['bridge'].rstrip(':')} rstp_enable=true",
    "O-L2-004": lambda c: ("# if not authorised (removes ALL mirrors on the bridge):\n"
                           "sudo ovs-vsctl clear bridge <BRIDGE> mirrors"),
    "O-VIS-001": lambda c: ('sudo ovs-vsctl -- --id=@s create sflow agent=<UPLINK> target="\\"<COLLECTOR-IP>:6343\\"" '
                            "header=128 sampling=64 polling=10 -- set bridge <BRIDGE> sflow=@s"),
}

# --------------------------------------------------------------------------- #
# pfSense CE / Plus (GUI steps)
# --------------------------------------------------------------------------- #
PADM = "System > Advanced > Admin Access"


def _rule(c) -> str:
    return c["_t"].split(":")[0]


PFS: Dict[str, Callable[[dict], str]] = {
    "PF-MGMT-001": lambda c: f"{PADM}: Protocol = HTTPS; SSL/TLS Certificate = a trusted cert from System > Certificate Manager.",
    "PF-MGMT-003": lambda c: f"{PADM}: untick 'Disable DNS Rebinding Checks'.",
    "PF-MGMT-004": lambda c: f"{PADM}: untick 'Disable HTTP_REFERER enforcement check'.",
    "PF-MGMT-005": lambda c: "System > User Manager > Settings: Session timeout = 30.",
    "PF-MGMT-006": lambda c: f"{PADM} > Console Options: tick 'Password protect the console menu'.",
    "PF-SSH-001": lambda c: ("System > User Manager > [your admin]: paste your public key in 'Authorized SSH Keys'; test it. "
                             f"Then {PADM} > Secure Shell: SSHd Key Only = Public Key Only."),
    "PF-SSH-002": lambda c: "Firewall > Rules > WAN: delete the rule allowing SSH to the firewall; administer via VPN or LAN.",
    "PF-AUTH-001": lambda c: ("System > User Manager > Authentication Servers > Add: RADIUS (e.g. with an MFA provider) or LDAP. "
                              "Test in Diagnostics > Authentication. Then System > User Manager > Settings: "
                              "Authentication Server = the new server (local accounts stay as fallback)."),
    "PF-AUTH-002": lambda c: ("System > User Manager > Add: a named user in group 'admins'. Log in as it, then edit 'admin' "
                              "and tick 'Disabled'."),
    "PF-AUTH-003": lambda c: "System > User Manager > Add: one named account per administrator, group 'admins'.",
    "PF-SNMP-001": lambda c: "Services > SNMP: untick Enable, or set a long random Read Community String and restrict UDP/161 to the NMS.",
    "PF-SNMP-002": lambda c: "Firewall > Rules > [interface]: allow UDP/161 only from the NMS host; Services > SNMP: Bind Interfaces = that interface.",
    "PF-SNMP-003": lambda c: "Services > SNMP: replace the Read Community String with a long random value.",
    "PF-LOG-001": lambda c: ("Status > System Logs > Settings > Remote Logging Options: tick 'Enable Remote Logging', "
                             "Remote log servers = <SYSLOG-IP>:514, Remote Syslog Contents = Everything."),
    "PF-LOG-002": lambda c: "System > General Setup > Time server(s): add two or more NTP servers.",
    "PF-NET-001": lambda c: "Interfaces > WAN > Reserved Networks: tick 'Block private networks and loopback addresses' (skip if the WAN is RFC1918 in a lab).",
    "PF-NET-002": lambda c: "Interfaces > WAN > Reserved Networks: tick 'Block bogon networks'.",
    "PF-IDS-001": lambda c: ("System > Package Manager > Available Packages: install Suricata. Services > Suricata > Global "
                             "Settings: enable ET Open, update rules. Interfaces > Add: WAN, enable; switch to Inline IPS "
                             "once alerts are tuned."),
    "PF-POL-001": lambda c: f"Firewall > Rules > WAN: delete {_rule(c)}. Publish servers with Firewall > NAT > Port Forward for exact ports only.",
    "PF-POL-002": lambda c: f"Firewall > Rules > WAN: edit {_rule(c)} - Protocol TCP, Destination Port Range = only the published service.",
    "PF-POL-003": lambda c: f"Firewall > Rules > WAN: delete {_rule(c)}. Remote admin via VPN > OpenVPN/WireGuard; allow the GUI only from the tunnel network.",
    "PF-POL-004": lambda c: f"Firewall > Rules: edit {_rule(c)}, tick 'Log packets that are handled by this rule'.",
    "PF-POL-005": lambda c: f"Firewall > Rules: delete {c['_t'].replace('Disabled ', '').split(' (')[0]} after confirming with its owner.",
    "PF-POL-006": lambda c: f"Firewall > Rules: drag {c['_t'].split(' is shadowed')[0]} above the catch-all rule, then Save and Apply.",
    "PF-POL-007": lambda c: ("Firewall > Aliases: RFC1918 (10/8, 172.16/12, 192.168/16) and OUT_ALLOWED ports (53, 80, 123, 443). "
                             "Rules on that interface, in order: pass DNS to 'This Firewall'; block net -> RFC1918 (log); "
                             f"pass net -> any ports OUT_ALLOWED. Then disable and later delete {_rule(c)}."),
    "PF-VPN-001": lambda c: "VPN > IPsec > Tunnels (or VPN > OpenVPN > Servers): AES-256-GCM / AES-256 + SHA-256, DH group 14+ (19/20 preferred); OpenVPN: Data Encryption Algorithms = AES-256-GCM, CHACHA20-POLY1305.",
    "PF-VPN-002": lambda c: "VPN > IPsec > Tunnels > Phase 1: DH Group 14 minimum (19/20 preferred) on both peers.",
}

TABLES = {"cisco_ios": CISCO, "fortios": FORTI, "opnsense": OPN, "pfsense": PFS, "openvswitch": OVS}


def apply_fixes(report) -> None:
    """Attach a suggested corrected configuration to every finding."""
    table = TABLES.get(report.vendor, {})
    for f in report.findings:
        fn = table.get(f.check_id)
        if not fn:
            continue
        c = ctx(f)
        c["_t"] = f.title
        try:
            f.fix = fn(c)
        except Exception:  # noqa: BLE001
            f.fix = ""


# --------------------------------------------------------------------------- #
# Remediation script per device
# --------------------------------------------------------------------------- #
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
HEADER = ("Proposed remediation for {host} ({vendor} {version}) generated by {product} {tool}.\n"
          "Review every line, replace <PLACEHOLDERS>, and apply in a maintenance window with\n"
          "console/out-of-band access. Order: critical first.")


def _firmware_block(report, comment: str) -> List[str]:
    if not report.vulns:
        return []
    fixed = [v for v in report.vulns if v.get("fixed_in")]
    target = ""
    if fixed:
        from vulnfeed import vcmp  # local import to avoid a hard dependency
        target = max((v["fixed_in"] for v in fixed), key=_cmp_key(vcmp))
    kev = [v["id"] for v in report.vulns if v.get("kev")]
    lines = [f"{comment} FIRMWARE: {len(report.vulns)} known CVE(s) affect {report.version}."]
    if target:
        lines.append(f"{comment}   Minimum version that fixes every range-matched CVE in this branch: {target}")
    last = [v for v in report.vulns if v.get("last_affected") and not v.get("fixed_in")]
    if last:
        from vulnfeed import vcmp
        top = max(last, key=lambda v: _cmp_key(vcmp)(v["last_affected"]))
        lines.append(f"{comment}   Also needs a release later than {top['last_affected']} ({top['id']}; check the advisory).")
    exact = [v["id"] for v in report.vulns if v.get("match") == "exact" and not v.get("fixed_in")]
    if exact:
        lines.append(f"{comment}   Exact-release matches (fixed build in vendor advisory): {', '.join(exact[:8])}")
    if kev:
        lines.append(f"{comment}   Actively exploited (CISA KEV): {', '.join(kev[:12])}")
    lines.append(f"{comment}   Upgrade first; config hardening does not close firmware vulnerabilities.")
    return lines


def _cmp_key(vcmp):
    import functools
    return functools.cmp_to_key(vcmp)


def build_script(report, tool_version: str = "", product: str = "netaudit") -> str:
    v = report.vendor
    items = sorted([f for f in report.findings if f.fix and f.severity != "info"],
                   key=lambda f: (SEV_ORDER[f.severity], f.check_id))
    seen, blocks = set(), []
    for f in items:
        if f.fix in seen:
            continue
        seen.add(f.fix)
        blocks.append((f, f.fix))
    head = HEADER.format(host=report.hostname, vendor=v, version=report.version or "?", tool=tool_version,
                         product=" ".join(str(product).split())[:80] or "netaudit")

    try:
        import platforms
        P = platforms.REGISTRY.get(v)
    except ImportError:
        P = None
    if P is not None:
        cm = P.comment
        out = [f"{cm} " + l for l in head.splitlines()] + _firmware_block(report, cm)
        if P.prologue:
            out += [cm, P.prologue]
        for f, fix in blocks:
            out += [f"{cm} [{f.severity.upper()}] {f.check_id} {f.title}", fix, cm]
        if P.epilogue:
            out.append(P.epilogue)
        return "\n".join(out) + "\n"
    if v == "cisco_ios":
        out = ["! " + l for l in head.splitlines()] + _firmware_block(report, "!") + ["!", "configure terminal"]
        for f, fix in blocks:
            out += [f"! [{f.severity.upper()}] {f.check_id} {f.title}", fix, "!"]
        out += ["end", "! verify, then: copy running-config startup-config"]
        return "\n".join(out) + "\n"

    if v == "fortios":
        out = ["# " + l for l in head.splitlines()] + _firmware_block(report, "#")
        unsel: Dict[str, set] = {}
        rest = []
        for f, fix in blocks:
            m = re.search(r'edit "([^"]+)"\n\s+unselect allowaccess ([^\n]+)', fix)
            if f.check_id.startswith("F-MGMT") and m:
                unsel.setdefault(m.group(1), set()).update(m.group(2).split())
            else:
                rest.append((f, fix))
        if unsel:
            out.append("# [MGMT] remove unsafe administrative access")
            out.append("config system interface")
            for iface, protos in unsel.items():
                out += [f'    edit "{iface}"', f"        unselect allowaccess {' '.join(sorted(protos))}", "    next"]
            out.append("end")
        for f, fix in rest:
            out += [f"# [{f.severity.upper()}] {f.check_id} {f.title}", fix]
        return "\n".join(out) + "\n"

    if v in ("opnsense", "pfsense"):
        out = [head, ""] + _firmware_block(report, "-") + [""]
        for i, (f, fix) in enumerate(blocks, 1):
            out.append(f"{i}. [{f.severity.upper()}] {f.check_id} {f.title}\n   {fix}")
        out.append("\nClick Apply after each firewall change and keep a second admin session open.")
        return "\n".join(out) + "\n"

    if v == "openvswitch":
        out = ["#!/usr/bin/env bash", "# " + head.replace("\n", "\n# ")] + _firmware_block(report, "#")
        out += ["set -euo pipefail", ""]
        for f, fix in blocks:
            out += [f"# [{f.severity.upper()}] {f.check_id} {f.title}", fix, ""]
        return "\n".join(out) + "\n"
    return ""
