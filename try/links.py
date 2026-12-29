"""links.py FOLDER: symbolic links whose targets are written with /, as os.symlink makes them."""
import os
import sys

os.chdir(sys.argv[1])
os.symlink("sub/x.txt", "py-file")
os.symlink("sub", "py-dir", target_is_directory=True)
