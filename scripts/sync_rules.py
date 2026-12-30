"""Build yy.conf from an upstream snapshot. Run from repository root."""
from pathlib import Path
import re
import sys

SOURCE = Path("sr_cnip_ad.conf")
OUTPUT = Path("yy.conf")
URL = "https://raw.githubusercontent.com/MeteorGeminy/Shadowrocket-ADBlock-Rules-Forever/release/yy.conf"
EXCEPTIONS = set("dnsleaktest.com ipleak.net browserleaks.com browserleaks.org vpnunlimited.com whrq.net".split())
LOCAL = "192.168.0.0/16 10.0.0.0/8 172.16.0.0/12 127.0.0.0/8 fe80::/10 fc00::/7 ::1/128".split()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def split_config(text):
    require(re.findall(r"^\[.+\]$", text, re.M) == [
        "[General]", "[Rule]", "[URL Rewrite]", "[MITM]"], "Unexpected sections")
    head, rest = text.split("[Rule]\n")
    rules, tail = rest.split("[URL Rewrite]\n")
    return head, rules, tail


def build(source, previous, settings):
    head, rules, tail = split_config(source)
    old_head, old_rules, old_tail = split_config(previous)
    # Require review for upstream changes outside the rule list.
    general = head.split("[General]\n")[1]
    require(general == old_head.split("[General]\n")[1] and tail == old_tail,
            "Review upstream General, rewrite or MITM changes")
    require(0.8 * len(old_rules) <= len(rules) <= 1.3 * len(old_rules)
            and rules.count("\n") > 30000, "Unexpected rule volume")
    keys = [line.split("=", 1)[0].strip().lower() for line in settings.splitlines()
            if line.strip() and not line.startswith("#")]
    require(len(keys) == len(set(keys)) and {"dns-server", "fallback-dns-server",
            "proxy-dns-server", "direct-dns-server"} <= set(keys), "Check custom DNS settings")
    out = ["# yy.conf | MeteorGeminy | adapted from Johnshall sr_cnip_ad.conf and PR #653",
           "# https://github.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever",
           "[General]", "update-url = " + URL, settings.strip()]
    out.extend(x for x in general.splitlines() if x.startswith(("skip-proxy =", "bypass-tun =")))
    out.append("[Rule]")
    removed = set()
    count = 0
    for line in rules.splitlines():
        raw, mark, comment = line.partition("#")
        fields = [f.strip().lower() for f in raw.split(",")]
        kind = fields[0]
        if line.strip().lower() == "# dns leak":
            continue
        if kind:
            require(kind in {"domain", "domain-suffix", "domain-keyword", "ip-cidr",
                             "ip-cidr6", "geoip", "final"}, "Review new rule type")
        if kind in {"domain", "domain-suffix"} and fields[1] in EXCEPTIONS and fields[2] == "proxy":
            removed.add(fields[1])
            continue
        if kind == "geoip":
            require(fields[1:3] == ["cn", "direct"], "Review new GEOIP rule")
            out.append("DOMAIN-SUFFIX,cn,DIRECT")
            out.extend("IP-CIDR," + net + ",DIRECT,no-resolve" for net in LOCAL)
        if kind in {"ip-cidr", "ip-cidr6", "geoip"} and "no-resolve" not in fields:
            line = raw.rstrip() + ",no-resolve" + (" #" + comment if mark else "")
            count += 1
        out.append(line)
    result = "\n".join(out) + "\n[URL Rewrite]\n" + tail
    _, generated, _ = split_config(result)
    require(generated.strip().lower().endswith("final,proxy") and
            generated.lower().count("final,") == 1 and
            generated.lower().count("geoip,cn,direct,no-resolve") == 1, "Bad routing fallback")
    require(not any(d in generated.lower() for d in EXCEPTIONS), "Check remaining test rules")
    print(f"Removed {len(removed)} test domains, added no-resolve to {count} rules")
    return result


if __name__ == "__main__":
    previous = SOURCE.read_text(encoding="utf-8")
    source = Path(sys.argv[1]).read_text(encoding="utf-8") if len(sys.argv) > 1 else previous
    result = build(source, previous, Path("custom/dns.conf").read_text(encoding="utf-8"))
    # Ignore nightly timestamp-only changes.
    if OUTPUT.exists() and OUTPUT.read_text(encoding="utf-8") == result and split_config(source)[1] == split_config(previous)[1]:
        print("No rule or profile changes")
    else:
        SOURCE.write_text(source, encoding="utf-8")
        OUTPUT.write_text(result, encoding="utf-8")
