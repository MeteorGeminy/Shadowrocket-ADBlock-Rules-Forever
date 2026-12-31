"""Build yy.conf from upstream rules and dnsmasq-china-list. Run from repository root."""
import argparse
from pathlib import Path
import re

SOURCE = Path("sr_cnip_ad.conf")
OUTPUT = Path("yy.conf")
URL = "https://raw.githubusercontent.com/MeteorGeminy/Shadowrocket-ADBlock-Rules-Forever/release/yy.conf"
EXCEPTIONS = set("dnsleaktest.com ipleak.net browserleaks.com browserleaks.org vpnunlimited.com whrq.net".split())
LOCAL = "192.168.0.0/16 10.0.0.0/8 172.16.0.0/12 127.0.0.0/8 fe80::/10 fc00::/7 ::1/128".split()
BEGIN = "# BEGIN China domains | github.com/felixonmars/dnsmasq-china-list (WTFPL-2.0)"
END = "# END China domains"
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
DOMAIN = re.compile(rf"{LABEL}(?:\.{LABEL})*")
PROTECTED = EXCEPTIONS | set(
    "google.com youtube.com googleapis.com gstatic.com googlevideo.com dns.google "
    "cloudflare-dns.com claude.ai claude.com anthropic.com openai.com chatgpt.com "
    "github.com githubusercontent.com".split())


def require(condition, message):
    if not condition:
        raise ValueError(message)


def split_config(text):
    require(re.findall(r"^\[.+\]$", text, re.M) == [
        "[General]", "[Rule]", "[URL Rewrite]", "[MITM]"], "Unexpected sections")
    head, rest = text.split("[Rule]\n")
    rules, tail = rest.split("[URL Rewrite]\n")
    return head, rules, tail


def suffixes(domain):
    parts = domain.split(".")
    return (".".join(parts[i:]) for i in range(len(parts)))


def parse_china(text):
    # Import only validated names, never upstream DNS addresses or rule directives.
    domains = set()
    for line in text.splitlines():
        line = line.partition("#")[0].strip()
        if not line:
            continue
        match = re.fullmatch(r"server=/([^/]+)/[0-9.]+", line)
        require(match, "Unexpected China list format")
        name = match[1].lower()
        require(len(name) <= 253 and DOMAIN.fullmatch(name), "Invalid domain")
        if "." not in name or name.endswith(".cn") or name.split(".")[-1].isdigit():
            continue
        if re.fullmatch(r"(?:com|co|org|net|edu|gov|ac|ne)\.[a-z]{2}", name):
            continue
        if PROTECTED.isdisjoint(suffixes(name)):
            domains.add(name)
    return domains


def published_domains(profile):
    # The inline block is also the offline snapshot. No second subscription needed.
    if BEGIN not in profile:
        return set()
    require(profile.count(BEGIN) == profile.count(END) == 1, "Invalid China block")
    block = profile.split(BEGIN, 1)[1].split(END, 1)[0].strip()
    domains = set()
    for line in block.splitlines():
        fields = line.split(",")
        require(len(fields) == 3 and fields[0] == "DOMAIN-SUFFIX" and
                fields[2] == "DIRECT" and DOMAIN.fullmatch(fields[1]), "Bad cached rule")
        domains.add(fields[1])
    return domains


def build(source, previous, settings, domains):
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
    earlier = set()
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
        if kind == "domain-suffix":
            earlier.add(fields[1])
        if kind == "geoip":
            require(fields[1:3] == ["cn", "direct"], "Review new GEOIP rule")
            # Insert after upstream ad blocking and explicit proxy rules.
            require(not removed.intersection(domains), "Unexpected test domains")
            names = [d for d in sorted(domains) if earlier.isdisjoint(suffixes(d))]
            require(80000 <= len(names) <= 180000, "Unexpected China list size")
            out.append(BEGIN)
            out.extend("DOMAIN-SUFFIX," + d + ",DIRECT" for d in names)
            out.append(END)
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("upstream", nargs="?", type=Path, default=SOURCE)
    parser.add_argument("--china-list", type=Path, help="accelerated-domains.china.conf")
    args = parser.parse_args()
    previous = SOURCE.read_text(encoding="utf-8")
    source = args.upstream.read_text(encoding="utf-8")
    old = OUTPUT.read_text(encoding="utf-8") if OUTPUT.exists() else ""
    cached = published_domains(old)
    domains = parse_china(args.china_list.read_text(encoding="utf-8")) if args.china_list else cached
    result = build(source, previous, Path("custom/dns.conf").read_text(encoding="utf-8"), domains)
    current = published_domains(result)
    if cached:
        require(len(current ^ cached) <= len(cached) * 0.1, "China list changed by over 10%")
    print(f"China rules: {len(current)}, +{len(current-cached)} -{len(cached-current)}")
    # Ignore nightly timestamp-only changes.
    if old == result and split_config(source)[1] == split_config(previous)[1]:
        print("No rule or profile changes")
    else:
        SOURCE.write_text(source, encoding="utf-8")
        OUTPUT.write_text(result, encoding="utf-8")


if __name__ == "__main__":
    main()
