import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
import zipfile
from meadeo_mcp.security import SafetyError, origin, archive_path, platform_key, save_json, load_json, extract_archive
from meadeo_mcp.transport import decode_sse, ProtocolError, HttpMCP, NoRedirect, structured

class CoreTests(unittest.TestCase):
    def test_https_origin(self): self.assertEqual(origin("https://mcp.example.com/"),"https://mcp.example.com")
    def test_loopback(self): self.assertEqual(origin("http://127.0.0.1:9876"),"http://127.0.0.1:9876")
    def test_remote_http_denied(self):
        with self.assertRaises(SafetyError): origin("http://mcp.example.com")
    def test_credential_in_url_denied(self):
        with self.assertRaises(SafetyError): origin("https://user:secret@example.com")
    def test_query_denied(self):
        with self.assertRaises(SafetyError): origin("https://example.com?token=secret")
    def test_paths_denied(self):
        with self.assertRaises(SafetyError): origin("https://example.com/mcp")
    def test_loopback_lookalike_denied(self):
        with self.assertRaises(SafetyError): origin("http://localhost.example.com")
    def test_bad_port(self):
        with self.assertRaises(SafetyError): origin("https://example.com:99999")
    def test_all_six_platforms(self):
        for system,machine in (("Darwin","arm64"),("Darwin","x86_64"),("Linux","aarch64"),("Linux","x86_64"),("Windows","ARM64"),("Windows","AMD64")):
            self.assertIn(platform_key(system,machine),{"darwin-arm64","darwin-amd64","linux-arm64","linux-amd64","windows-arm64","windows-amd64"})
    def test_unsupported_platform_not_mislabeled(self):
        with self.assertRaises(SafetyError): platform_key("iOS","arm64")
    def test_archive_traversal(self):
        for path in ("../x","a/../../x","/tmp/x","C:/temp/x","..\\x"):
            with self.subTest(path=path),self.assertRaises(SafetyError):archive_path(path)
    def test_safe_archive_name(self): self.assertEqual(archive_path("bin/tool"),Path("bin/tool"))
    def test_atomic_private_state(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"config.json";save_json(p,{"test":"not-a-real-secret"})
            self.assertEqual(load_json(p),{"test":"not-a-real-secret"})
            if os.name!="nt":self.assertEqual(p.stat().st_mode & 0o777,0o600)
    def test_tar_symlink_denied(self):
        with tempfile.TemporaryDirectory() as d:
            d=Path(d);p=d/"bad.tar.gz";out=d/"out";out.mkdir()
            with tarfile.open(p,"w:gz") as t:
                info=tarfile.TarInfo("escape");info.type=tarfile.SYMTYPE;info.linkname="/tmp";t.addfile(info)
            with self.assertRaises(SafetyError):extract_archive(p,out)
    def test_zip_traversal_denied(self):
        with tempfile.TemporaryDirectory() as d:
            d=Path(d);p=d/"bad.zip";out=d/"out";out.mkdir()
            with zipfile.ZipFile(p,"w") as z:z.writestr("../escape.txt","bad")
            with self.assertRaises(SafetyError):extract_archive(p,out)
    def test_safe_archive_extract(self):
        with tempfile.TemporaryDirectory() as d:
            d=Path(d);p=d/"ok.zip";out=d/"out";out.mkdir()
            with zipfile.ZipFile(p,"w") as z:z.writestr("bin/test.txt","ok")
            extract_archive(p,out);self.assertEqual((out/"bin/test.txt").read_text(),"ok")
    def test_sse(self):
        result=decode_sse([b': ping\n',b'data: {"id":1,"result":{}}\n',b'\n'],1)
        self.assertEqual(result["result"],{})
    def test_sse_multiline(self):
        result=decode_sse([b'data: {"id":2,\n',b'data: "result":{"ok":true}}\n',b'\n'],2)
        self.assertTrue(result["result"]["ok"])
    def test_sse_wrong_id(self):
        with self.assertRaises(ProtocolError):decode_sse([b'data: {"id":9}\n',b'\n'],1)
    def test_sse_budget(self):
        with self.assertRaises(ProtocolError):decode_sse([b'x'*100],1,limit=10)
    def test_redirect_refused(self):self.assertIsNone(NoRedirect().redirect_request(None,None,302,None,None,"https://other.example"))
    def test_structured(self):self.assertEqual(structured({"structuredContent":{"ok":True}}),{"ok":True})
    def test_text_json(self):self.assertEqual(structured({"content":[{"type":"text","text":"{\"ok\":true}"}]}),{"ok":True})
    def test_missing_structured(self):
        with self.assertRaises(ProtocolError):structured({"content":[]})

if __name__=="__main__":unittest.main()
