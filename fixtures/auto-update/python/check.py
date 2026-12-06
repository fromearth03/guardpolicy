from pathlib import Path
import sys
import idna

assert Path(idna.__file__).resolve().is_relative_to(Path(sys.prefix))
assert idna.encode('café.example') == b'xn--caf-dma.example'
print('Python dependency check passed')
