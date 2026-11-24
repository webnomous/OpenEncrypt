These two public test fixtures were encrypted by the original macOS
OpenEncryptCore v1.0.0 Swift implementation, not by this Python port. They
contain only the fixed test strings and directory names in test_engine.py.
The public fixture password is "OpenEncrypt café fixture".

The fixture bridge used FileCrypter.encrypt with the original default chunk
size and test-only Argon2id settings of 64 KiB, 2 passes and 2 lanes. This
makes the regression tests fast. Production encryption uses the original
2 GiB, 4-pass, 4-lane profile. The port's production output was separately
decrypted byte-for-byte by the original Swift core using a 2,097,408-byte
file with three content chunks. A folder containing a nested file, an empty
file and an empty directory was exchanged and compared in both directions.
