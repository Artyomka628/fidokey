import gzip
from pathlib import Path

source = Path(__file__).with_name("fk_font8x12.gz")
target = Path(__file__).with_name("fk_font8x12.h")
target.write_bytes(gzip.decompress(source.read_bytes()))
