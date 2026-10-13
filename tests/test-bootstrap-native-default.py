"""Exercise the actual bootstrap vendor block with default setup selection."""
from pathlib import Path
import os,subprocess,tempfile,unittest
ROOT=Path(__file__).resolve().parents[1]
class NativeDefault(unittest.TestCase):
    def test_default_does_not_run_vendor_maintenance(self):
        source=(ROOT/'bootstrap.sh').read_text()
        start=source.index('if [ "$CLAUDE_SETUP" -eq 1 ]; then')
        end=source.index('# Step 10:',start)
        block=source[start:end]
        with tempfile.TemporaryDirectory() as directory:
            env={'PATH':'/usr/bin:/bin','HOME':directory,'CLAUDE_SETUP':'0'}
            result=subprocess.run(['/bin/bash','-eu','-c',block],env=env,capture_output=True,text=True)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertIn('Claude compatibility setup skipped',result.stdout)
            self.assertEqual(list(Path(directory).iterdir()),[])
if __name__=='__main__':unittest.main()
