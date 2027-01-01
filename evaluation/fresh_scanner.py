"""Does the scanner only know the challenge's own examples?  Check it on new text.

Two rounds of short messages, typed the way people type.  Each round was
written before we looked at how the scanner does on it.  Round 1 showed 12
misses, which were then fixed, so only its FIRST result counts as a test.
Round 2 was written before those fixes and measured once after them.

    python3 -m evaluation.fresh_scanner
"""

from __future__ import annotations

from boundary_guard import redact

# (message, part that must not survive)
ROUND_1 = [
    ("my number's 07911 123456, ring after 5", '123456'),
    ('Mobile (Tuesdays only): 0171-5551234', '5551234'),
    ('You can reach me on +61 2 5550 1234', '1234'),
    ('WhatsApp: 0044 7700 900982', '900982'),
    ('call 1 800 555 0199', '0199'),
    ('Card no 4000056655665556 exp 11/28', '5665'),
    ('visa 4000 0566 5566 5556, 123 on the back', '5566'),
    ('pay to GB29NWBK60161331926819', '60161331'),
    ('BIC COBADEFFXXX', 'COBADEFF'),
    ('acct# 0012345678', '12345678'),
    ('my account is 12-3456789-0', '3456789'),
    ('His social is 457-55-5462', '5462'),
    ('SSN (last seen on form): 457 55 5462', '5462'),
    ('AHV-Nr. 756.1234.5678.97', '5678'),
    ('NINO: QQ 12 34 56 A', '34 56'),
    ('Passport: C01X00T47', 'C01X00T47'),
    ('license D1234567 expires 2029', 'D1234567'),
    ('RRN 850101-2345678', '2345678'),
    ('wifi: BlueHorse_2291', 'BlueHorse_2291'),
    ('the wifi pass is sunny-Kiwi-88', 'Kiwi-88'),
    ('root / toor1234', 'toor1234'),
    ('user admin pw S3same!open', 'S3same'),
    ('PASSWORD\tS3same!open', 'S3same'),
    ('use code 771203 to log in', '771203'),
    ('Your one-time passcode is 90 41 77', '90 41 77'),
    ('gate code: #4471', '4471'),
    ('GITHUB_TOKEN: ghs_abcdefghijklmnopqrstuvwxyz0123456789', 'ghs_abc'),
    ('aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY', 'wJalr'),
    ("-H 'X-Api-Key: 3f9a77c2b1'", '3f9a77c2b1'),
    ('mongodb+srv://app:Pa55phrase@cluster0.example.net', 'Pa55phrase'),
    ('https://example.com/reset?token=8d7f6a5b4c3d', '8d7f6a5b'),
    ('Cookie: auth=eyA9f8s7d6f5g4h3', 'eyA9f8'),
    ('PuTTY key passphrase -> rose.garden.42', 'garden.42'),
    ('private key: 0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318', '4c0883a6'),
    ('ana.silva (at) mail (dot) example', 'silva'),
    ('ana.silva AT mail DOT example', 'silva'),
    ('Ana Silva <ana@sub.mail.example>', 'ana@sub'),
    ('ssh deploy@10.8.0.3', '10.8.0.3'),
    ('ip address 172.16.254.1/24', '172.16.254.1'),
    ('from 2001:4860:4860::8888', '4860'),
]
ROUND_1_HARMLESS = [
    'The 2027 budget is 4,500,000',
    'ticket 07911 closed',
    'Room 0171, building 5',
    'see RFC 2616 section 14.9.1.2',
    'It passed 88 of 90 tests',
    'the pass is valid until 2028',
    'code review at 14:30',
    'use code WELCOME at checkout',
    'error code 500123',
    'postal code 80331',
    'zip code 902101',
    'dress code: black tie',
    'gate 44, row 71',
    'part no. 4000-0566',
    'license: MIT',
    'license plate rules',
    'version 172.16 of the draft',
    '2001: A Space Odyssey',
    'social media 457 likes',
    'account manager: Lea',
    'My account was closed in 2024',
    'card game night',
    'Visa application 2027',
    'routing the cable',
    'swift reply needed',
    'contact us in 2027',
    'call me maybe',
    'text 100 people',
    'reach 5000 users',
    'passport office opens at 9',
    'wifi is down',
    'root cause: DNS',
    'the key 4 steps',
    'session=2 of 5',
    'call 14 people by 2027',
    'desk 14-2',
]
ROUND_2 = [
    ('Try him on (07700) 900 461 this evening', '900 461'),
    ('Her new number is 020 7946 0991', '0991'),
    ('T 0151 496 0733 / F 0151 496 0734', '0733'),
    ('cell is 646.555.0137', '0137'),
    ('Reachable under +49-151-5550-1937', '1937'),
    ('tel. 06 5555 0182', '0182'),
    ('mastercard ending soon: 5555-5555-5555-4444', '5555-4444'),
    ('amex 3782 822463 10005', '822463'),
    ('charge it to 6011000990139424', '990139424'),
    ('Konto: DE89 3704 0044 0532 0130 00', '3704'),
    ('sort code 20-00-00, account 55779911', '55779911'),
    ('Routing 021000021', '021000021'),
    ('SSN# 536-22-8145', '8145'),
    ('social sec. no. 536228145', '536228145'),
    ('NI number AB 12 34 56 C', '34 56'),
    ('Reisepass C01X0006H', 'C01X0006H'),
    ('driver license no: S530-4601-2345', '4601'),
    ('passport is 533380006', '533380006'),
    ('CPF 529.982.247-25', '982.247'),
    ('Aadhaar 2341 2341 2346', '2341'),
    ('the guest network password is Maple!Leaf7', 'Leaf7'),
    ('PIN for the safe: 80 42 17', '80 42 17'),
    ('alarm code 5521', '5521'),
    ('Zoom passcode 884120', '884120'),
    ('enter 663201 to verify your login', '663201'),
    ('login: jsmith pw: Winter#2026', 'Winter#'),
    ("pass = 'k9-Harbor-Tango'", 'Harbor'),
    ('ftp credentials deploy:Zx81spectrum', 'Zx81'),
    ('my password used to be Gr33nTea!', 'Gr33n'),
    ('unlock phrase: correct-horse-7-battery', 'horse-7'),
    ('STRIPE_SECRET=sk_live_' '4eC39HqLyjWDarjtT1zdp7dc', '4eC39'),
    ('Authorization: Basic dXNlcjpodW50ZXIyMg==', 'dXNlcjpodW50'),
    ("client_secret: 'q8Q~9sKx.vLm2'", '9sKx'),
    ('postgres://svc:tiger99@db.internal:5432/x', 'tiger99'),
    ('https://files.example/a.pdf?sig=Zm9vYmFyMTIzNDU2', 'Zm9vYmFy'),
    ('Set-Cookie: sessionid=38afes7a8b2c11; Path=/', '38afes7a'),
    ('seed for the wallet key: 5Kb8kLf9zgWQnogidDA76MzPL6TsZZY36hWXMssSzNydYXYB9KF', '5Kb8kLf9'),
    ('write to lee.wong{at}post.example', 'wong'),
    ('joao@correio.example;maria@correio.example', 'maria'),
    ('server 10.20.30.40:8443', '10.20.30.40'),
    ('ping fe80::1ff:fe23:4567:890a', '4567:890a'),
]
ROUND_2_HARMLESS = [
    'Chapter 07700 of the archive',
    'The new number is 12% higher',
    'his number of goals is 31',
    'F 16 and T 34 are vehicles',
    'tel aviv 2027 trip',
    'Konto gesperrt seit 2024',
    'sort by code 20',
    'social sector no. 5',
    'NI is Northern Ireland',
    'Reisepass abgelaufen 2025',
    'license 2.0 of the software',
    'driver version 530.46.01',
    'PIN the note on wall 80',
    'alarm at 5:21',
    'zoom level 884',
    'enter 25 to continue the list',
    'login attempts: 12',
    'pass 2 of 3 done',
    'password reset took 10 minutes',
    'the secret is good flour',
    'unlock phase 7 begins',
    'Basic training 2027',
    'token economy',
    'signature on page 12',
    'cookie recipe: 200g flour',
    'seed for the garden: 5 kg',
    'write at post 12',
    'server room 10.20',
    'wifi 6 router arrived',
    'wifi: 2 routers',
    'root / tuber crops',
    'root / branch 2027',
    'admin / finance team 2',
    'code 4471 failed the build',
    'gate: 14',
    'http status code 404',
    'key: 3 items left',
    'private key rotation in 2027',
    'passport size 35x45',
    'license plate stickers 2026',
]


def misses(rows):
    return [text for text, value in rows if value in redact(text)]


def false_alarms(rows):
    return [text for text in rows if redact(text) != text]


def main() -> int:
    for name, private, harmless in (("round 1", ROUND_1, ROUND_1_HARMLESS), ("round 2", ROUND_2, ROUND_2_HARMLESS)):
        missed, wrong = misses(private), false_alarms(harmless)
        print(f"{name}: hidden {len(private) - len(missed)}/{len(private)}, harmless text changed {len(wrong)}/{len(harmless)}")
        for text in missed:
            print("   missed:", text)
        for text in wrong:
            print("   changed:", text, "->", redact(text))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
