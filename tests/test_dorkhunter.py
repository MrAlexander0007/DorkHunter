import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))
import dorkhunter as dh

class TestNormalize(unittest.TestCase):
    def test_plain(self): self.assertEqual(dh.normalize_target("target.com"), "target.com")
    def test_url_and_www_and_path(self): self.assertEqual(dh.normalize_target("https://www.Target.com/login?x=1"), "target.com")
    def test_subdomain_kept(self): self.assertEqual(dh.normalize_target("api.target.com"), "api.target.com")
    def test_wildcard_rejected(self):
        with self.assertRaises(ValueError): dh.normalize_target("*.target.com")
    def test_garbage_rejected(self):
        with self.assertRaises(ValueError): dh.normalize_target("not a domain!!")
    def test_root_domain(self):
        self.assertEqual(dh.root_domain("api.shop.target.co.in"), "target.co.in")
        self.assertEqual(dh.root_domain("api.target.com"), "target.com")

class TestDorks(unittest.TestCase):
    def setUp(self): self.dorks = dh.build_dorks("target.com")
    def test_counts_v2(self):
        self.assertGreaterEqual(len([d for d in self.dorks if d["engine"]=="google"]), 90)
        self.assertGreaterEqual(len([d for d in self.dorks if d["engine"]=="github"]), 50)
        self.assertGreaterEqual(len([d for d in self.dorks if d["engine"]=="shodan"]), 75)
        self.assertGreaterEqual(len(self.dorks), 310)
        for e in ("bing","censys","fofa","zoomeye"):
            self.assertGreaterEqual(len([d for d in self.dorks if d["engine"]==e]), 18)
    def test_key_categories_present(self):
        cats = {d["category"] for d in self.dorks}
        for c in ["Sensitive data","SQLi prone","Admin access","Origin IP","XSS prone","SSRF prone","DevOps exposed","Databases"]:
            self.assertIn(c, cats)
    def test_target_filled_everywhere(self):
        for d in self.dorks:
            for ph in ("{target}","{root}","{company}"):
                self.assertNotIn(ph, d["query"])
    def test_urls_encoded(self):
        for d in self.dorks:
            self.assertTrue(d["url"].startswith("https://"))
            self.assertNotIn(" ", d["url"])
    def test_no_duplicates(self):
        keys=[(d["engine"],d["query"],d["url"]) for d in self.dorks]
        self.assertEqual(len(keys), len(set(keys)))
    def test_shodan_no_or_syntax(self):
        for d in self.dorks:
            if d["engine"]=="shodan":
                self.assertNotIn(" OR ", d["query"])
    def test_subdomain_uses_root(self):
        dorks = dh.build_dorks("api.target.com")
        q=[d for d in dorks if d["name"]=="All indexed pages"][0]["query"]
        self.assertEqual(q, "site:target.com")
    def test_favicon_dorks(self):
        dorks = dh.build_dorks("target.com", favicon_hash=116323821)
        self.assertTrue(any("http.favicon.hash:116323821" in d["query"] for d in dorks))
    def test_mmh3_known_vectors(self):
        self.assertEqual(dh.mmh3_x86_32(b""), 0)
        self.assertEqual(dh.mmh3_x86_32(b"foo"), -156908512)

if __name__ == "__main__": unittest.main()
