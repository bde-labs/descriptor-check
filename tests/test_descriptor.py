import hashlib
import io
import json
import os
import re
import tempfile
import unittest
from unittest.mock import patch, mock_open
from descriptor_check import check_descriptor, check_lines, descsum_check, descsum_create, main
from descriptor_check.base58check import ALPHABET, decode
from tests.vectors import VALID_KEYS, INVALID_KEYS, VALID_TR, INVALID_TR

K = VALID_KEYS[0]
X = VALID_TR[0][3:-1]

def ids(text):
    return [f.check_id for f in check_descriptor(text)]

def run_cli(*args):
    out, err = io.StringIO(), io.StringIO()
    status = main(list(args), out, err)
    return status, out.getvalue(), err.getvalue()

class DescriptorTests(unittest.TestCase):
    def test_bip380_checksum_vectors_and_never_raising(self):
        self.assertEqual(descsum_create('raw(deadbeef)'), 'raw(deadbeef)#89f8spxm')
        self.assertTrue(descsum_check('raw(deadbeef)#89f8spxm'))
        self.assertFalse(check_descriptor('raw(deadbeef)'))
        self.assertEqual(check_descriptor('raw(deadbeef)', require_checksum=True)[0].message, 'Missing checksum')
        vectors = (
            ('raw(deadbeef)#', 'Expected 8 character checksum, not 0 characters'),
            ('raw(deadbeef)#89f8spxmx', 'Expected 8 character checksum, not 9 characters'),
            ('raw(deadbeef)#89f8spx', 'Expected 8 character checksum, not 7 characters'),
            ('raw(deedbeef)#89f8spxm', "Provided checksum '89f8spxm' does not match computed checksum 'xj8ljs75'"),
            ('raw(deedbeef)##9f8spxm', "Multiple '#' symbols"),
            # BIP 380 uses an all-zero checksum here; any valid-charset checksum gives the same payload error.
            ('raw(Ü)#qqqqqqqq', 'Invalid characters in payload'),
        )
        for s, message in vectors:
            with self.subTest(vector=s):
                self.assertFalse(descsum_check(s))
                descsum_create(s)
                findings = check_descriptor(s)
                self.assertEqual([(f.check_id, f.severity, f.message) for f in findings],
                                 [('checksum', 'error', message)])
        for s in ('abc', ''):
            self.assertFalse(descsum_check(s))
            descsum_create(s)
            self.assertTrue(check_descriptor(s))

    def test_measured_checksums_case_and_invalid_letters(self):
        self.assertTrue(descsum_create(f'tr({X})').endswith('#dh4fyxrd'))
        self.assertTrue(descsum_create(f'wpkh({K})').endswith('#y5hu0dmm'))
        findings = check_descriptor(f'wpkH({K})#y5hu0dmm')
        self.assertIn('6pkezujn', findings[0].message)
        self.assertEqual(findings[1].severity, 'warning')
        for char in ('M','b'):
            self.assertIn(f"'{char}'", check_descriptor('raw(deadbeef)#89f8spx'+char)[0].message)
        self.assertEqual(check_descriptor('raw(deadbeef)#89f8spxm#89f8spxm')[0].message, "Multiple '#' symbols")

    def test_bip380_valid_key_expressions(self):
        self.assertEqual(len(VALID_KEYS), 21)
        for key in VALID_KEYS:
            text = f'pk({key})'
            with self.subTest(key=key):
                self.assertEqual(check_descriptor(text), [])
                self.assertEqual(check_descriptor(descsum_create(text)), [])

    def test_bip380_invalid_key_expressions(self):
        self.assertEqual(len(INVALID_KEYS), 16)
        for key in INVALID_KEYS + [f'{VALID_KEYS[7]}/0/*/1', f'{VALID_KEYS[7]}/2147483648', f'{VALID_KEYS[7]}/1_0', f'{VALID_KEYS[7]}/1H', f'{VALID_KEYS[7]}//0']:
            with self.subTest(key=key):
                self.assertIn('key-expr', ids(f'pk({key})'))

    def test_bip386_valid_and_invalid_tr_descriptors(self):
        for text in VALID_TR:
            with self.subTest(text=text): self.assertEqual(check_descriptor(text), [])
        for text in INVALID_TR:
            with self.subTest(text=text): self.assertIn('tr-rules', ids(text))

    def test_tr_tree_shapes_and_xonly_outside_tr(self):
        self.assertIn('tr-rules', ids(f'pk({X})'))
        for text in ('tr()', f'tr({X},a,b)', f'tr({X},{{pk({X})}})', f'tr({X},{{pk({X}),pk({X}),pk({X})}})', f'tr({X},{{pk({X}),}})', f'tr({X},{{pk({X}),pk({X}))', f'tr({X},wsh(pk({K})))'):
            with self.subTest(text=text): self.assertIn('tr-rules', ids(text))

    def test_unmatched_parenthesis_is_script_expr(self):
        for text in (f'tr({X}))', f'pk({K}))', f'tr({X},pk({X})))', f'tr({X},{{pk({X}),pk({X}}})', f'wsh(pk({K})'):
            with self.subTest(text=text):
                found = ids(text)
                self.assertIn('script-expr', found)
                self.assertNotIn('tr-rules', found)

    def test_base58check_bip_keys_and_mutations(self):
        keys = set(re.findall(r'(?:xpub|xprv|[5KL])[1-9A-HJ-NP-Za-km-z]{40,110}', ' '.join(VALID_KEYS + VALID_TR), re.ASCII))
        self.assertEqual(len(keys), 5)
        for key in keys:
            self.assertEqual(check_descriptor(f'pk({key})'), [])
            self.assertIn('key-form', ids(f'pk(1{key})'))
            mutated = key[:-1] + ('1' if key[-1] != '1' else '2')
            self.assertIn('key-form', ids(f'pk({mutated})'))
        for token in ('04' + 'ab'*32, '02' + 'ab'*64, 'tpub123', 'invalid'):
            self.assertIn('key-form', ids(f'pk({token})'))

    def test_extended_key_data_marker_is_validated(self):
        def encode(payload):
            data = payload + hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
            number, out = int.from_bytes(data, 'big'), ''
            while number:
                number, rem = divmod(number, 58)
                out = ALPHABET[rem] + out
            return '1' * (len(data) - len(data.lstrip(b'\0'))) + out
        keys = set(re.findall(r'(?:xpub|xprv)[1-9A-HJ-NP-Za-km-z]{100,112}', ' '.join(VALID_KEYS + VALID_TR), re.ASCII))
        self.assertTrue(any(k.startswith('xpub') for k in keys))
        self.assertTrue(any(k.startswith('xprv') for k in keys))
        for key in keys:
            payload, error = decode(key)
            self.assertEqual(error, '')
            self.assertEqual(encode(payload), key)
            bad_markers = (0x04, 0x00, 0x01) if key.startswith('xpub') else (0x01, 0x02, 0x03)
            for marker in bad_markers:
                with self.subTest(key=key[:8], marker=marker):
                    mutated = encode(payload[:45] + bytes([marker]) + payload[46:])
                    found = check_descriptor(f'pk({mutated})')
                    self.assertIn('key-form', [f.check_id for f in found])
                    self.assertTrue(any('key data marker' in f.message for f in found))

    def test_bip381_382_383_384_385_387_rules(self):
        for key in VALID_KEYS[1], VALID_KEYS[5]:
            for text in (f'wpkh({key})', f'wsh(pk({key}))'):
                self.assertIn('script-expr', ids(text))
        self.assertEqual(ids('sh(wsh(multi(1,' + ','.join([K]*20) + ')))'), [])
        self.assertIn('script-expr', ids('sh(multi(1,' + ','.join([K]*16) + '))'))
        self.assertIn('script-expr', ids('sh(multi(1,' + ','.join([VALID_KEYS[1]]*8) + '))'))
        for text in (f'sh(sh(pk({K})))', f'wsh(wsh(pk({K})))', 'raw(asdf)', f'multi(0,{K})', f'multi(3,{K},{K})', f'multi_a(1,{K})'):
            with self.subTest(text=text): self.assertIn('script-expr', ids(text))
        for name in ('multi_a','sortedmulti_a'):
            self.assertEqual(ids(f'tr({X},{name}(1,{K}))'), [])

    def test_unknown_expressions_warning_and_exit_zero(self):
        for text in ('musig(pk(x))', 'rawtr(pk(x))', 'sp(pk(x))',
                     f'tr({X},unknown(pk(x)))'):
            with self.subTest(text=text):
                findings = check_descriptor(text)
                self.assertEqual(len(findings), 1)
                finding = findings[0]
                self.assertEqual((finding.check_id, finding.severity, finding.message), ('script-expr','warning','unknown expression, not checked'))
                with patch('builtins.open', mock_open(read_data=(text + '\n').encode())):
                    status, out, err = run_cli('input')
                self.assertEqual(status, 0)
                self.assertEqual(out, 'input:1 script-expr warning: unknown expression, not checked\n'
                                 'SUMMARY files=1 descriptors=1 errors=0 warnings=1\n')
                self.assertEqual(err, '')

    def test_cli_options_json_and_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            non_utf8 = os.path.join(tmp, 'non_utf8.bin')
            with open(non_utf8, 'wb') as handle:
                handle.write(b'raw(deadbeef)\xff\xfe\n')
            for args in ((), ('--bogus',), ('--json','--json','x'), ('--require-checksum','--require-checksum','x'), ('missing-file',), (non_utf8,)):
                status, out, err = run_cli(*args)
                self.assertEqual((status, out, len(err.splitlines())), (2, '', 1))
        status, out, err = run_cli('--json', '--require-checksum', 'samples/public.txt')
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(out)['summary'], {'files': 1, 'descriptors': 29, 'errors': 0, 'warnings': 0})
        status, out, err = run_cli('samples/broken.txt')
        self.assertEqual(status, 1)
        self.assertEqual(out, EXPECTED_BROKEN)
        status, out, err = run_cli('--json', 'samples/broken.txt')
        self.assertEqual(status, 1)
        self.assertEqual(json.loads(out), {
            'findings': [
                {'file': 'samples/broken.txt', 'line': line, 'check_id': check_id,
                 'severity': severity, 'message': message}
                for line, check_id, severity, message in EXPECTED_BROKEN_FINDINGS
            ],
            'summary': {'files': 1, 'descriptors': 10, 'errors': 9, 'warnings': 1},
        })
        self.assertEqual(err, '')
        count, findings = check_lines('x', '// comment\r\n\r\nraw(deadbeef)\r\n //not-comment\n')
        self.assertEqual(count, 2)
        self.assertEqual(findings[0].line, 4)
        status, out, err = run_cli('samples/public.txt', 'samples/broken.txt')
        self.assertEqual(status, 1)
        self.assertTrue(out.endswith('SUMMARY files=2 descriptors=39 errors=9 warnings=1\n'))

EXPECTED_BROKEN = """samples/broken.txt:2 checksum error: Multiple '#' symbols
samples/broken.txt:3 checksum error: Expected 8 character checksum, not 7 characters
samples/broken.txt:4 checksum error: Invalid checksum character 'M'
samples/broken.txt:5 checksum error: Invalid characters in payload
samples/broken.txt:6 checksum error: Provided checksum '89f8spxm' does not match computed checksum 'xj8ljs75'
samples/broken.txt:7 key-expr error: Invalid key origin fingerprint 'deadbef' (expected 8 hex characters)
samples/broken.txt:8 key-form error: Invalid xpub base58check: invalid base58check checksum
samples/broken.txt:9 tr-rules error: tr() is only valid as a top-level expression
samples/broken.txt:10 script-expr error: Uncompressed WIF key is not allowed in this SegWit descriptor
samples/broken.txt:11 script-expr warning: unknown expression, not checked
SUMMARY files=1 descriptors=10 errors=9 warnings=1
"""

EXPECTED_BROKEN_FINDINGS = (
    (2, 'checksum', 'error', "Multiple '#' symbols"),
    (3, 'checksum', 'error', 'Expected 8 character checksum, not 7 characters'),
    (4, 'checksum', 'error', "Invalid checksum character 'M'"),
    (5, 'checksum', 'error', 'Invalid characters in payload'),
    (6, 'checksum', 'error', "Provided checksum '89f8spxm' does not match computed checksum 'xj8ljs75'"),
    (7, 'key-expr', 'error', "Invalid key origin fingerprint 'deadbef' (expected 8 hex characters)"),
    (8, 'key-form', 'error', 'Invalid xpub base58check: invalid base58check checksum'),
    (9, 'tr-rules', 'error', 'tr() is only valid as a top-level expression'),
    (10, 'script-expr', 'error', 'Uncompressed WIF key is not allowed in this SegWit descriptor'),
    (11, 'script-expr', 'warning', 'unknown expression, not checked'),
)
