from totp8 import generate_totp

secret = b"12345678901234567890123456789012"

test_cases = [
    (59, "46119246"),
    (1111111109, "68084774"),
    (1111111111, "67062674"),
    (1234567890, "91819424"),
    (2000000000, "90698825"),
    (20000000000, "77737706")
]

for timestamp, expected in test_cases:

    actual = generate_totp(
        secret,
        timestamp=timestamp,
        digits=8
    )

    print("Expected:", expected)
    print("Actual:  ", actual)
    print("PASS" if actual == expected else "FAIL")
    print("----------------------")

    assert actual == expected, f"RFC 6238 vector failed at {timestamp}"

print("All RFC 6238 SHA-256 test vectors passed.")