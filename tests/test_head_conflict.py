import os,pathlib,subprocess,tempfile,unittest
class HeadConflict(unittest.TestCase):
    def git(self,cwd,*args,ok=True):
        p=subprocess.run(["git","-C",str(cwd),*args],capture_output=True,text=True)
        if ok:self.assertEqual(p.returncode,0,p.stderr)
        return p
    def test_non_fast_forward_cannot_overwrite(self):
        with tempfile.TemporaryDirectory() as td:
            root=pathlib.Path(td)
            remote=root/"remote.git";remote.mkdir()
            self.git(remote,"init","--bare","--initial-branch=main")
            a=root/"a";b=root/"b"
            self.git(root,"clone",str(remote),str(a))
            self.git(a,"config","user.name","test");self.git(a,"config","user.email","test@example.invalid")
            (a/"Sub").write_text("baseline")
            self.git(a,"add","Sub"); self.git(a,"commit","-m","baseline")
            self.git(a,"push","origin","HEAD:main")
            self.git(root,"clone",str(remote),str(b))
            self.git(b,"config","user.name","test");self.git(b,"config","user.email","test@example.invalid")
            (a/"Sub").write_text("newer");self.git(a,"commit","-am","newer");self.git(a,"push","origin","HEAD:main")
            (b/"Sub").write_text("stale");self.git(b,"commit","-am","stale")
            self.assertNotEqual(self.git(b,"push","origin","HEAD:main",ok=False).returncode,0)
            self.assertEqual(self.git(remote,"show","main:Sub").stdout,"newer")
