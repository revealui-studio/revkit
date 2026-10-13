"""Run a selected local synthetic launcher image with fixture resource requirements."""
import argparse
import re
import subprocess

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('image', help='Exact local sha256 image ID')
args = parser.parse_args()
if not re.fullmatch(r'sha256:[0-9a-f]{64}', args.image):
    parser.error('An exact local image ID is required')
actual = subprocess.check_output(
    ['/usr/bin/docker', 'image', 'inspect', '--format', '{{.Id}}', args.image],
    text=True, timeout=30).strip()
if actual != args.image:
    raise SystemExit('Local image identity differs')
# The fixture duplicates fd 2048, then lowers the child limit to prove that
# broker descriptor closure covers already-open descriptors above that limit.
subprocess.run(['/usr/bin/docker', 'run', '--rm', '--network=none',
                '--cpus=2', '--memory=1g', '--memory-swap=1g', '--pids-limit=256',
                '--ulimit', 'nofile=4096:4096', args.image], check=True)
