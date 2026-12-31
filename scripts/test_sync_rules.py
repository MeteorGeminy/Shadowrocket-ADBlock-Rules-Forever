"""Offline checks for the generated Shadowrocket subscription."""
import unittest
from pathlib import Path

from sync_rules import (BEGIN, END, EXCEPTIONS, OUTPUT, PROTECTED, SOURCE,
                        build, parse_china, published_domains, split_config)


class ProfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = SOURCE.read_text(encoding="utf-8")
        cls.profile = OUTPUT.read_text(encoding="utf-8")
        cls.settings = Path("custom/dns.conf").read_text(encoding="utf-8")
        cls.head, rules, cls.tail = split_config(cls.profile)
        cls.rules = [line.partition("#")[0].strip().lower().split(",")
                     for line in rules.splitlines() if line and not line.startswith("#")]

    def route(self, host):
        # Follow the first matching domain rule, without doing an IP lookup.
        for rule in self.rules:
            kind, pattern = rule[:2]
            if kind == "final":
                return pattern
            if ((kind == "domain-suffix" and ("." + host).endswith("." + pattern))
                    or (kind == "domain" and pattern == host)
                    or (kind == "domain-keyword" and pattern in host)):
                return rule[2]
        self.fail("Missing FINAL rule")

    def test_direct(self):
        for host in ("www.baidu.com", "www.taobao.com", "item.jd.com", "weixin.qq.com",
                     "www.wechat.com", "www.bilibili.com", "www.dingtalk.com", "www.gov.cn"):
            with self.subTest(host=host):
                self.assertEqual(self.route(host), "direct")

    def test_proxy(self):
        for host in ("www.google.com", "claude.ai", "api.anthropic.com", "chatgpt.com",
                     "api.openai.com", "example.top", "notbaidu.com.invalid"):
            with self.subTest(host=host):
                self.assertEqual(self.route(host), "proxy")

    def test_policy_priority(self):
        before, _, after = self.profile.partition(BEGIN)
        self.assertIn("DOMAIN-SUFFIX,cn,DIRECT", after.split(END)[1])
        # Preserve every upstream ad rule ahead of the added DIRECT domains.
        ads = [line for line in self.source.splitlines()
               if line.lower().startswith("domain-suffix,") and line.lower().endswith(",reject")]
        self.assertGreater(len(ads), 30000)
        self.assertTrue(set(ads).issubset(before.splitlines()))
        if "DOMAIN-SUFFIX,eclick.baidu.com,Reject" in ads:
            self.assertEqual(self.route("eclick.baidu.com"), "reject")
        self.assertNotIn("DOMAIN-SUFFIX,top,DIRECT", self.profile)
        self.assertTrue(PROTECTED.isdisjoint(published_domains(self.profile)))
        for domain in EXCEPTIONS:
            self.assertNotIn(domain, self.profile.lower())

    def test_settings(self):
        self.assertIn(self.settings.strip(), self.head)
        for key in ("dns-server", "direct-dns-server", "fallback-dns-server"):
            values = [s.split("=", 1)[1].strip() for s in self.head.splitlines()
                      if s.partition("=")[0].strip() == key]
            self.assertEqual(len(values), 1)
            self.assertTrue(values[0].startswith("https://"))
        self.assertEqual(self.tail, split_config(self.source)[2])

    def test_parse_only_names(self):
        rows = ["example.com", "taobao.com", "google.com", "mail.google.com",
                "top", "cn", "whrq.net", "co.uk", "1.2.3.4", "example.cn"]
        data = "\n".join("server=/" + d + "/114.114.114.114" for d in rows)
        self.assertEqual(parse_china(data + "\n#server=/disabled.net/1.1.1.1"),
                         {"example.com", "taobao.com"})
        for bad in ("[Script]", "server=/a.org,PROXY/1.1.1.1", "server=/bad..org/8.8.8.8"):
            with self.assertRaises(ValueError):
                parse_china(bad)

    def test_truncated_inputs(self):
        for source in (self.source[:300], self.source):
            with self.assertRaises(ValueError):
                build(source, self.source, self.settings, {"qq.com"})


if __name__ == "__main__":
    unittest.main()
