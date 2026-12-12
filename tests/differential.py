import hashlib
import hmac
import subprocess
import sys

PYTHON_NAMES = {
    "md5": "md5", "sha1": "sha1", "sha224": "sha224", "sha256": "sha256",
    "sha384": "sha384", "sha512": "sha512", "sha512/224": "sha512_224",
    "sha512/256": "sha512_256", "sha3-224": "sha3_224", "sha3-256": "sha3_256",
    "sha3-384": "sha3_384", "sha3-512": "sha3_512", "shake128": "shake_128",
    "shake256": "shake_256", "blake2b-512": "blake2b", "blake2s-256": "blake2s",
}

OPENSSL_NAMES = {
    "md5": "MD5", "sha1": "SHA1", "sha224": "SHA224", "sha256": "SHA256",
    "sha384": "SHA384", "sha512": "SHA512", "sha512/224": "SHA512-224",
    "sha512/256": "SHA512-256", "sha3-224": "SHA3-224", "sha3-256": "SHA3-256",
    "sha3-384": "SHA3-384", "sha3-512": "SHA3-512", "shake128": "SHAKE128",
    "shake256": "SHAKE256", "blake2b-512": "BLAKE2B-512", "blake2s-256": "BLAKE2S-256",
}


def unhex(field):
    return bytes.fromhex(field[1:])


def python_digest(name, size, message):
    h = hashlib.new(PYTHON_NAMES[name], message)
    return h.digest(size) if name.startswith("shake") else h.digest()


def python_hmac(name, key, message):
    return hmac.new(key, message, PYTHON_NAMES[name]).digest()


# RFC 5869 section 2: Python's standard library has no HKDF.
def python_hkdf_extract(name, key, salt):
    return hmac.new(salt, key, PYTHON_NAMES[name]).digest()


def python_hkdf_expand(name, prk, info, size):
    out, previous, i = b"", b"", 1
    while len(out) < size:
        previous = hmac.new(prk, previous + info + bytes([i]), PYTHON_NAMES[name]).digest()
        out += previous
        i += 1
    return out[:size]


def openssl(arguments, stdin=b""):
    result = subprocess.run(["openssl"] + arguments, input=stdin, capture_output=True)
    if result.returncode != 0:
        return None
    return result.stdout


def openssl_hex(arguments, stdin=b""):
    out = openssl(arguments, stdin)
    if out is None:
        return None
    return bytes.fromhex(out.decode().strip().replace(":", ""))


def openssl_digest(name, size, message):
    arguments = ["dgst", "-" + OPENSSL_NAMES[name].lower(), "-binary"]
    if name.startswith("shake"):
        arguments += ["-xoflen", str(size)]
    return openssl(arguments, message)


def openssl_hmac(name, key, message):
    return openssl_hex(["mac", "-digest", OPENSSL_NAMES[name], "-macopt", "hexkey:" + key.hex(), "HMAC"],
                       message)


def openssl_kdf(kind, size, options):
    arguments = ["kdf", "-keylen", str(size)]
    for option in options:
        arguments += ["-kdfopt", option]
    return openssl_hex(arguments + [kind])


def compute(fields):
    op, name = fields[0], fields[1]
    if op == "digest":
        size, message = int(fields[2]), unhex(fields[3])
        return python_digest(name, size, message), openssl_digest(name, size, message)
    if op == "hmac":
        key, message = unhex(fields[2]), unhex(fields[3])
        return python_hmac(name, key, message), openssl_hmac(name, key, message)
    digest = "digest:" + OPENSSL_NAMES[name]
    if op == "hkdf":
        key, salt, info, size = unhex(fields[2]), unhex(fields[3]), unhex(fields[4]), int(fields[5])
        python = python_hkdf_expand(name, python_hkdf_extract(name, key, salt), info, size)
        return python, openssl_kdf("HKDF", size, [digest, "hexkey:" + key.hex(), "hexsalt:" + salt.hex(),
                                                  "hexinfo:" + info.hex()])
    if op == "hkdf-extract":
        key, salt = unhex(fields[2]), unhex(fields[3])
        python = python_hkdf_extract(name, key, salt)
        return python, openssl_kdf("HKDF", len(python), [digest, "mode:EXTRACT_ONLY", "hexkey:" + key.hex(),
                                                         "hexsalt:" + salt.hex()])
    if op == "hkdf-expand":
        prk, info, size = unhex(fields[2]), unhex(fields[3]), int(fields[4])
        return python_hkdf_expand(name, prk, info, size), openssl_kdf(
            "HKDF", size, [digest, "mode:EXPAND_ONLY", "hexkey:" + prk.hex(), "hexinfo:" + info.hex()])
    if op == "pbkdf2":
        password, salt, iterations, size = unhex(fields[2]), unhex(fields[3]), int(fields[4]), int(fields[5])
        python = hashlib.pbkdf2_hmac(PYTHON_NAMES[name], password, salt, iterations, size)
        return python, openssl_kdf("PBKDF2", size, [digest, "hexpass:" + password.hex(), "hexsalt:" + salt.hex(),
                                                    "iter:" + str(iterations), "pkcs5:1"])
    raise ValueError("unknown operation " + op)


def written(result):
    return "none" if result is None else "x" + result.hex()


def main(cases_path, results_path):
    with open(cases_path) as cases, open(results_path, "w") as results:
        for line in cases:
            number, *fields = line.split()
            python, openssl_result = compute(fields)
            results.write(f"{number} {written(python)} {written(openssl_result)}\n")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
