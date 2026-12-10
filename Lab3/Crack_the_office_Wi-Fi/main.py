import shutil
import subprocess
import tempfile
from pathlib import Path

# Capture and target parameters.
CAP = "capture_1.pcap"
PREFIX = "Acme"
DIGITS = 6

HASHCAT_MODE = "22000"  # WPA-PBKDF2-PMKID+EAPOL
MASK = PREFIX + "?d" * DIGITS


def run(command, ok_codes=(0,)):
    """Run a command and return its standard output.

    hashcat returns 1 when the keyspace is exhausted, so callers can accept
    that exit code as a normal outcome; any other failure is raised.
    """
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode not in ok_codes:
        raise RuntimeError(f"{command[0]} failed:\n{result.stderr.strip()}")
    return result.stdout




def extract_handshakes(hash_file):
    """Convert the capture into a hashcat 22000 file with hcxpcapngtool.
    """
    run(["hcxpcapngtool", "-o", str(hash_file), CAP])
    
    return hash_file


def crack(hash_file, potfile):
    """Run an offline mask attack (Acme + 6 digits) with hashcat.

    The passphrase format is known, so a straight mask attack is enough: every
    candidate is tried and hashcat recomputes the MIC until one matches.
    """
    run([
        "hashcat",
        "-m", HASHCAT_MODE,
        "-a", "3",              # mask attack
        str(hash_file),
        MASK,
        "--potfile-path", str(potfile),
        "--quiet",
        "-w", "3",
    ], ok_codes=(0, 1))
    return potfile


def mac(raw):
    """Format a raw hexadecimal MAC address as aa:bb:cc:dd:ee:ff."""
    return ":".join(raw[i:i + 2] for i in range(0, len(raw), 2))


def recovered_passwords(hash_file, potfile):
    """Read the cracked passwords from hashcat's potfile.
    """
    out = run([
        "hashcat",
        "-m", HASHCAT_MODE,
        str(hash_file),
        "--potfile-path", str(potfile),
        "--show",
    ])
    results = []
    for line in out.splitlines():
        if not line.strip():
            continue
        _mic, bssid, sta, _ssid, password = line.split(":", 4)
        results.append((bssid, sta, password))
    return results


if __name__ == "__main__":

    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        hash_file = tmp / "handshake.22000"
        potfile = tmp / "hashcat.potfile"

        extract_handshakes(hash_file)
        crack(hash_file, potfile)

        passwords = recovered_passwords(hash_file, potfile)
        if not passwords:
            print(f"No passphrase found")
        for bssid, sta, password in passwords:
            print(f"Recovered password: {password}")
