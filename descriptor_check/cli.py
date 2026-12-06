"""Command-line interface for descriptor checking."""
from dataclasses import asdict
import json
import sys
from typing import TextIO
from .parser import CheckReport, check_lines

def main(argv: list[str] | None = None, stdout: TextIO | None = None, stderr: TextIO | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if stdout is None:
        stdout = sys.stdout
    if stderr is None:
        stderr = sys.stderr
    options = set()
    files = []
    for arg in argv:
        if arg.startswith('-'):
            if arg not in ('--json', '--require-checksum') or arg in options:
                print('Invalid or duplicate option', file=stderr)
                return 2
            options.add(arg)
        else:
            files.append(arg)
    if not files:
        print('At least one file is required', file=stderr)
        return 2
    contents = []
    for path in files:
        try:
            with open(path, 'rb') as source:
                contents.append(source.read().decode('utf-8'))
        except (OSError, UnicodeError, ValueError):
            print(f'Cannot read file as UTF-8: {path!r}', file=stderr)
            return 2
    report = CheckReport(len(files), 0, [])
    for path, text in zip(files, contents):
        count, findings = check_lines(path, text, require_checksum='--require-checksum' in options)
        report.descriptors += count
        report.findings.extend(findings)
    summary = {'files': report.files, 'descriptors': report.descriptors, 'errors': report.errors, 'warnings': report.warnings}
    if '--json' in options:
        print(json.dumps({'findings': [asdict(f) for f in report.findings], 'summary': summary}, indent=2), file=stdout)
    else:
        for finding in report.findings:
            print(f'{finding.file}:{finding.line} {finding.check_id} {finding.severity}: {finding.message}', file=stdout)
        print('SUMMARY ' + ' '.join(f'{key}={value}' for key, value in summary.items()), file=stdout)
    return int(report.errors > 0)
