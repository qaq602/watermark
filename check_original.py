"""Read-only source comparison; does not extract weights, environments or results."""
import argparse
import hashlib
import json
from pathlib import Path
import zipfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('original', help='ORIGINAL code directory or ZIP file')
    args = parser.parse_args()
    original = Path(args.original).expanduser().resolve()
    manifest = json.loads((Path(__file__).parent / 'SOURCE_BASELINE.json').read_text(encoding='utf-8'))
    differences = []
    archive = zipfile.ZipFile(original) if original.is_file() and zipfile.is_zipfile(original) else None
    try:
        for relative, reference in manifest['code_files'].items():
            data = None
            if archive:
                matches = [i for i in archive.infolist() if not i.is_dir() and
                           (i.filename.replace('\\', '/') in (relative, 'module_sis_benchmark/' + relative) or
                            i.filename.replace('\\', '/').endswith('/module_sis_benchmark/' + relative))]
                if len(matches) == 1 and matches[0].file_size < 2 * 1024 * 1024:
                    data = archive.read(matches[0])
            else:
                for root in (original, original / 'module_sis_benchmark'):
                    path = root / relative
                    if path.is_file():
                        data = path.read_bytes()
                        break
            if data is None:
                differences.append(dict(path=relative, status='missing_or_ambiguous'))
                continue
            normalized = data.replace(b'\r\n', b'\n').rstrip(b'\n') + b'\n'
            if hashlib.sha256(normalized).hexdigest() != reference['normalized_sha256']:
                differences.append(dict(path=relative, status='different_source'))
    finally:
        if archive:
            archive.close()
    print(json.dumps(dict(source_commit=manifest['source_commit'], checked_files=len(manifest['code_files']),
                          all_checked_files_match=not differences, differences=differences,
                          note='Only listed code files are compared; weights and generated results are not read'),
                     ensure_ascii=False, indent=2))
    return 2 if differences else 0


if __name__ == '__main__':
    raise SystemExit(main())
