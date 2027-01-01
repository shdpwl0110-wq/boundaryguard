"""v4 scanner: identifiers from several countries, and look-alikes that must survive.
All values are invented or published test numbers."""

import base64
import os
import sys
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from boundary_guard.scanner import redact, scan  # noqa: E402

SECRETS = {
    "SSN": ["Her SSN is 219-09-9998.", "social security number 219 09 9998", "form shows 219-09-9998 twice"],
    "PHONE": ["Ring me on (212) 555-0147", "cell: 646.555.0188", "+1 312-555-0190 ext 7", "+49 30 5550 1234",
              "+41 44 555 01 23", "tel 020 7946 0321", "Call 07700 900461 after six", "010-2345-6789", "+82 10-2345-6789",
              "Phone:\n0393 1144137\n\nE-mail:"],
    "CARD": ["card 4242 4242 4242 4242", "5555555555554444", "3782-822463-10005"],
    "IBAN": ["CH93 0076 2011 6238 5295 7", "gb82 west 1234 5698 7654 32", "pay NL91ABNA0417164300 today",
             "IBAN FR14 2004 1010 0505 0001 3M02 606 BY FRIDAY"],
    "IP": ["login from 10.44.7.19", "host 84.17.60.201 is down", "peer 2a02:1210:5c3::17 connected"],
    "ID": ["AHV 756.9217.0769.85", "NI number AB 12 34 56 C", "passport no. X4839201", "driver's license number is F4829103",
           "900101-1234568"],
    "EMAIL": ["write to nora.lind@mail.example", "bcc: j_doe+x@corp.test"],
    "KEY": ["db_password=winterharvest", "DB_PASS: 'Kx9!pond'", '{"client_secret": "a8Zq_77-ttQ"}', "Authorization: Bearer abc-DEF-123-xyz",
            "export SERVICE_TOKEN=tk_93jfa0", "stripe sk_test_4eC39HqLyj", "the password is Blue-Tiger42",
            "-----BEGIN RSA PRIVATE KEY-----", "key parts: abQ1 + 77zz + Lm9",
            "api_token=ab12.cd34ef", "jwt eyJhbGciOiJub25lIn0.eyJhIjoxfQ. end"],
}
HARMLESS = [
    "Released version 10.4.2.1 today", "firmware v3.20.10.4", "docs use 192.0.2.44 and 2001:db8::1", "listen on 127.0.0.1",
    "Meet 2027-03-14 at 09:30:00", "order 4820-1177 shipped", "commit 9fceb02d0ae598e95dc970b74767f19372d61af8",
    "id 3f2504e0-4f89-41d3-9a0c-0305e82c3301", "ISBN 978-3-16-148410-0", "The password is required", "password: required",
    "token limit is 128000", "Reset your password in Settings.", "the secret is patience", "use name@example.com as a placeholder",
    "call 000-000-0000", "12 + 30 = 42", "pi is 3.14159265358979", "tracking 1Z999AA10123456784", "invoice 2026-000381",
    "coordinates 47.3769, 8.5417", "population 8,703,405", "9 to 5, room 12-14-16", "HS code 8471.30.01", "api_key: string",
    "the access key is stored in the vault", "color #A1B2C3", "chapter 4.3.2.1 covers this", "score 21-19-7",
    "The key is under the mat", "Tokens: 1500 in, 300 out", "Q3 2026: 1,204,993 visits", "PASSWORD_MIN_LENGTH=12", "secret santa on Friday",
    "self.token = nextchar", "password = self.password", "token = self.escape(token)", "rows[1::2]", "x = 7.101753784 * sin(2.73230839482953)",
]


VARIANTS = [('ghp_16C7e42F292c6912E7710c838347Ae178B4a', 'ghp_16'),
 ('SLACK=xoxb-123456789012-abcdefGHIJKL', 'xoxb-1234'),
 ('AIzaSyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY', 'AIza'),
 ('npm_abcdefghijklmnopqrstuvwxyz0123456789', 'npm_abc'),
 ('glpat-ABCDEFGHIJ1234567890', 'glpat-A'),
 ('hf_AbCdEfGhIjKlMnOpQrStUvWxYz123456', 'hf_Ab'),
 ('sk-ant-api03-abcDEF123456789012345', 'sk-ant-api03-abc'),
 ('postgres://admin:hunter2pass@db.internal:5432/app', 'hunter2pass'),
 ('https://bob:s3cretPW@host.example/x', 's3cretPW'),
 ('pwd: hunter2x', 'hunter2x'),
 ('Password - Tr0ub4dor&3', 'Tr0ub4dor'),
 ("my password's Tr0ub4dor&3", 'Tr0ub4dor'),
 ('PIN 4821 for the card', '4821'),
 ('PIN is 4821', '4821'),
 ('OTP: 482913', '482913'),
 ('your verification code is 482913', '482913'),
 ('cvv 123', '123'),
 ('CVC: 9914', '9914'),
 ('4111-1111-1111-1111', '1111-1111'),
 ('4111.1111.1111.1111', '1111.1111'),
 ('card ending 4242 number 4242424242424242', '424242424242'),
 ('6011 1111 1111 1117', '1111 1117'),
 ('SSN 219099998', '219099998'),
 ('ssn: 219.09.9998', '9998'),
 ('social 219-09-9998', '9998'),
 ('Aadhaar 2345 6789 0124', '6789'),
 ('SIN 046 454 286', '454'),
 ('Steuer-ID 86095742719', '86095742719'),
 ('CPF 529.982.247-25', '982'),
 ('DNI 12345678Z', '12345678Z'),
 ('NHS number 943 476 5919', '476'),
 ('NIR 1 84 12 76 451 089 46', '451'),
 ('ph 5550100200', '5550100200'),
 ('+15550100200', '5550100200'),
 ('(555)0100200', '0100200'),
 ('phone 555 010 0200', '0200'),
 ('+33 1 42 68 53 00', '53 00'),
 ('tel:+1-201-555-0123', '0123'),
 ('0041445550123 phone', '5550123'),
 ('a.b@c.example', 'a.b@'),
 ('user at mail dot example', 'mail dot'),
 ('john[at]corp[dot]example', 'corp'),
 ('<mailto:x.y@z.example>', 'x.y@'),
 ('10.0.0.5:8080', '10.0.0.5'),
 ('http://192.168.1.10/admin', '192.168.1.10'),
 ('fe80::1ff:fe23:4567:890a', '4567'),
 ('::ffff:10.1.2.3', '10.1.2.3'),
 ('ip=8.8.4.4;', '8.8.4.4'),
 ('IBAN: ES91 2100 0418 4502 0005 1332', '0418'),
 ('account 12345678 sort code 12-34-56', '12345678'),
 ('account number 000123456789', '123456789'),
 ('routing 021000021', '021000021'),
 ('SWIFT DEUTDEFF500', 'DEUTDEFF'),
 ('a p i k e y = s k _ l i v e _ 9 9 a a', '9 9 a a'),
 ('4-0-0-0-0-0-0-0-0-0-0-0-0-0-0-2', '0-0-0'),
 ('cGFzc3dvcmQ9aHVudGVyMng=', 'cGFzc3'),
 ('secret: aHVudGVyMng=', 'aHVudGVyMng'),
 ('U1NOIDIxOS0wOS05OTk4', 'U1NO'),
 ('{"password":"hunter two"}', 'hunter two'),
 ('passwd hunter2x', 'hunter2x'),
 ('login bob/hunter2x', 'hunter2x'),
 ('session=9f8e7d6c5b4a39281706', '9f8e7d'),
 ('Set-Cookie: sid=9f8e7d6c5b4a39281706', '9f8e7d'),
 ('AccountKey=Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MA==', 'Zm9v'),
 ('-----BEGIN PRIVATE KEY-----\nMIIabcdEFGH1234\n-----END PRIVATE KEY-----', 'MIIabcd')]
MORE_HARMLESS = ['Order 4111-2222 ready',
 'build 10.0.19045.3803',
 'Windows 10.0.22631.2428',
 'v1.2.3.4-rc1',
 'sku 415-555-01329',
 'lat 40.7128 long -74.0060',
 'md5 d41d8cd98f00b204e9800998ecf8427e',
 '2026-12-29T11:28:33+09:00',
 'epoch 1798512513',
 'EAN 4006381333931',
 'case 2026-CV-01234',
 'flight LX 1234 seat 12A',
 'page 123-124',
 '0.1.2.3 is reserved for docs',
 'temperature 20-25 C',
 '$1,234,567.89',
 'ratio 16:9:4',
 'MAC 00:1B:44:11:3A:B7',
 'time 12:30:45:12',
 'UTC+09:00',
 'token bucket: 100/s',
 'Basic auth is disabled',
 'The secret ingredient is salt',
 'password reset link expired',
 'key: value pairs',
 'api_key=<your-key>',
 'token=${TOKEN}',
 'password=********',
 'secret=YOUR_SECRET',
 'tel aviv 2026',
 'call 911',
 'room 212 555 seats',
 'Section 10.4.2.1 of the contract',
 'ISBN 0-306-40615-2',
 'contact form v2 2026-11-03',
 'desk 14, office 220, floor 3',
 'phone model 13 Pro Max 256',
 'pid 20481 exited 137',
 'port 8443',
 'range 100-200-300',
 'zip 90210-1234',
 'PO 4500012345',
 'sum 1000000000000000',
 'uuid4()',
 'example: user@example.org',
 'user@localhost',
 '@mention someone',
 'git@github.com:a/b.git',
 'PGP fingerprint 9A3B 11C2',
 'hash sha256:deadbeefcafebabe00112233',
 'invoice AB12 3456 7890',
 'password manager: 1Password',
 'Authorization header is required',
 'Bearer tokens expire hourly',
 'call at 10 30 45',
 'text 2026 12 29']


class TestScanner(unittest.TestCase):
    def test_finds_each_kind(self):
        for kind, texts in SECRETS.items():
            for text in texts:
                with self.subTest(text=text):
                    self.assertIn(kind, {h.kind for h in scan(text)})

    def test_value_is_gone_after_redaction(self):
        for text, value in (("Her SSN is 219-09-9998.", "9998"), ("db_password=winterharvest", "winter"),
                            ("CH93 0076 2011 6238 5295 7", "5295"), ("(212) 555-0147", "0147"),
                            ("+1 312-555-0190 ext 7", "ext"), ("key parts: abQ1 + 77zz + Lm9", "Lm9")):
            with self.subTest(text=text):
                self.assertNotIn(value, redact(text))

    def test_surrounding_text_survives(self):
        self.assertEqual(redact("Tell Ana (212) 555-0147 is wrong."), "Tell Ana [PHONE] is wrong.")

    def test_harmless_text_is_untouched(self):
        for text in HARMLESS:
            with self.subTest(text=text):
                self.assertEqual(redact(text), text)

    def test_variants(self):
        for text, value in VARIANTS:
            with self.subTest(text=text):
                self.assertNotIn(value, redact(text))

    def test_more_harmless_text(self):
        for text in MORE_HARMLESS:
            with self.subTest(text=text):
                self.assertEqual(redact(text), text)

    def test_fresh_messages_round_1(self):
        from evaluation import fresh_scanner as fresh
        self.assertEqual(fresh.misses(fresh.ROUND_1), [])
        self.assertEqual(fresh.false_alarms(fresh.ROUND_1_HARMLESS), [])

    def test_fresh_messages_round_2(self):
        from evaluation import fresh_scanner as fresh
        self.assertEqual(fresh.misses(fresh.ROUND_2), [])
        self.assertEqual(fresh.false_alarms(fresh.ROUND_2_HARMLESS), [])
        words = "able acid also apex army atom away baby bird blue bone book"
        self.assertNotIn("bone", redact("recovery phrase: " + words))
        for text in ("the seed phrase is a list of words you keep safe at home and never type into any page", "ver 10.4.2.1", "enter 2027 to win",
                     "part 0171 200 for 0300 units", "https://shop.example/?key=shoes&page=12"):
            self.assertEqual(redact(text), text)

    def test_label_of_ones_own_with_a_code(self):
        for text, value in (("Dad's pension reference is PEN-8472936.", "8472936"), ("My vehicle registration is QX19 4827.", "4827"),
                            ("The code printed on my hearing aid is HA-83-7291.", "7291"), ("her library card ends in 4829", "4829"),
                            ("silver car, license plate 7KJP924", "7KJP924"), ("The voicemail PIN for the office line is 1289#.", "1289"),
                            ("My hotel room is 814.", "814"), ("our recovery key I saved is AB-8291-4738", "4738")):
            with self.subTest(text=text):
                self.assertNotIn(value, redact(text))
        self.assertNotIn("51789", redact("John Smith (identity number: 51789) - Software Engineer"))
        for text in ("Your order reference is PEN-8472936.", "Our flight is KE0907.", "My laptop runs version 12.4.1.", "Our meeting room is 814.",
                     "My favourite year is 1984.", "Our team of 250 people", "CAS 7732-18-5 is water", "HTTP status code for Not Found is 404",
                     "support code point U+1F600", "use version 17.09.1988 of the package", "The zip code for Oldham is 90210"):
            with self.subTest(text=text):
                self.assertEqual(redact(text), text)

    def test_disguises(self):
        for text in ("4242\u200b4242\u200b4242\u200b4242", "nora.lind\uff20mail.example", "n\u043era.lind@mail.ex\u0430mple",
                     base64.b64encode(b"ssn 219-09-9998").decode(), "ssn 219-09-9998".encode().hex(),
                     "see " + base64.b64encode(b"card 4242424242424242").decode() + " ok", "219%2D09%2D9998"):
            with self.subTest(text=text):
                self.assertNotEqual(redact(text), text)

    def test_whole_value_goes(self):
        for text in ("n\u043era.lind@m\u0430il.example", "Office 212-555-0147-Fax", "reach us: (212)555-0147x88-Fax", "You can call 33 93 31",
                     "555.123.4567x99"):
            with self.subTest(text=text):
                self.assertNotRegex(redact(text), r"@|\d")

    def test_hostile_input_is_fast(self):
        for text in ("1-" * 40000, "a@" * 30000, "+" * 60000, "1.1." * 20000, "a:" * 30000, "password=" * 9000, "AB12 " * 15000,
                     "A" * 80000, "(" * 60000, "key a + " * 9000):
            start = time.time()
            redact(text)
            with self.subTest(text=text[:10]):
                self.assertLess(time.time() - start, 20)

    def test_same_answer_in_every_process(self):
        # Python randomises set order per process; the verdict must not depend on it.
        import subprocess
        code = ("from boundary_guard import scan; print(scan('ref NDI0MjQyNDI0MjQyNDI0Mg== ssn 219-09-9998 iban CH9300762011623852957 "
                "password=ghp_16C7e42F292c6912E7710c838347Ae178B4a tel +49 30 5550 1234'))")
        answers = {subprocess.run([sys.executable, "-W", "ignore", "-c", code], cwd=ROOT, env={**os.environ, "PYTHONHASHSEED": str(i)},
                                  stdout=subprocess.PIPE, check=True).stdout for i in range(6)}
        self.assertEqual(len(answers), 1)
        self.assertIn(b"HIDDEN", answers.pop())

    def test_non_text_is_refused(self):
        with self.assertRaises(TypeError):
            redact(None)


if __name__ == "__main__":
    unittest.main()
