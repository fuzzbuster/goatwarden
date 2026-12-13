#!/usr/bin/env python3
"""Compare pinned Goatwarden revisions with identical behavior tests and workloads."""
import argparse
import hashlib
import json
import re
import shutil
import statistics
import subprocess
import tempfile
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--base', default='80ae570')
parser.add_argument('--target', default='HEAD')
parser.add_argument('--samples', type=int, default=5)
parser.add_argument('--output', type=Path, required=True)
args = parser.parse_args()
if args.samples < 5:
    parser.error('use at least five alternating samples per revision')
repo = Path(__file__).resolve().parents[2]
output = args.output.resolve()
if output.exists() and (not output.is_dir() or any(output.iterdir())):
    parser.error('use a new or empty output directory')
output.mkdir(parents=True, exist_ok=True)

def run(command, cwd, logfile):
    result = subprocess.run(command, cwd=cwd, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    logfile.write_text(result.stdout)
    if result.returncode:
        print(result.stdout, flush=True)
        raise RuntimeError(f'{command} failed with exit {result.returncode}; see {logfile}')
    return result.stdout

revisions = {side: subprocess.check_output(['git', 'rev-parse', ref], cwd=repo, text=True).strip()
             for side, ref in [('A', args.base), ('B', args.target)]}
testfiles = ['internal/provider/bitwarden/field_contract_test.go', 'internal/provider/bitwarden/provider_test.go',
             'internal/cli/mcp_test.go', 'internal/store/entstore/request_list_test.go']
fixtures = {name: subprocess.check_output(['git', 'show', revisions['B'] + ':' + name], cwd=repo) for name in testfiles}
fixture_hashes = {name: hashlib.sha256(data).hexdigest() for name, data in fixtures.items()}
records = []
sandbox = Path(tempfile.mkdtemp(prefix='goatwarden-compare-'))
trees = {}
try:
    for side, revision in revisions.items():
        tree = sandbox / side
        subprocess.run(['git', 'worktree', 'add', '--detach', str(tree), revision], cwd=repo, check=True)
        trees[side] = tree
        for name, data in fixtures.items():
            (tree / name).write_bytes(data)
        run(['go', 'test', './internal/provider/bitwarden', './internal/cli', './internal/store/entstore',
             '-run', '^(TestItemFieldContract|TestBitwardenProviderAPIKeyFolderCollectionFieldsAndPreloginFallback|TestCLIMCPServerStdioProtocolToolsScrubbingAndStructuredErrors|TestListAccessRequests.*|TestListApprovalsBehaviorPin)$',
             '-count=1'], tree, output / f'{side}.behavior.log')
    for sample in range(1, args.samples + 1):
        for side, tree in trees.items():
            text = run(['go', 'test', './internal/store/entstore', '-run', '^$',
                        '-bench', '^BenchmarkList(AccessRequests|Approvals|ApprovalsHTTP)$',
                        '-benchmem', '-benchtime=200ms', '-count=1'], tree, output / f'{side}.{sample}.log')
            observed = 0
            for line in text.splitlines():
                if not line.startswith('Benchmark'):
                    continue
                tokens = line.split()
                name = re.sub(r'-\d+$', '', tokens[0])
                metrics = {tokens[i + 1]: float(tokens[i]) for i in range(2, len(tokens), 2)}
                if metrics.get('errors/op') != 0 or metrics.get('query-errors/op') != 0:
                    raise RuntimeError(f'{side}/{sample}/{name}: measured failures')
                expected_rows = int(name.rsplit('=', 1)[1])
                if metrics['rows/op'] != expected_rows:
                    raise RuntimeError(f'{side}/{sample}/{name}: work count differs')
                records.append({'side': side, 'sample': sample, 'executed_head': revisions[side],
                                'benchmark': name, 'iterations': int(tokens[1]), 'metrics': metrics})
                observed += 1
            if observed != 9:
                raise RuntimeError(f'{side}/{sample}: expected nine workloads, got {observed}')
            print(f'{side}{sample} {revisions[side][:7]} nine correct workloads, zero errors', flush=True)
    summaries = []
    for name in sorted({r['benchmark'] for r in records}):
        entry = {'benchmark': name}
        for side in trees:
            values = [r['metrics'] for r in records if r['benchmark'] == name and r['side'] == side]
            entry[side] = {metric: {'median': statistics.median([v[metric] for v in values]),
                                   'min': min(v[metric] for v in values), 'max': max(v[metric] for v in values)}
                           for metric in values[0]}
        summaries.append(entry)
    run(['go', 'test', './internal/store/entstore', '-run', '^$', '-bench', '^BenchmarkListApprovalsHTTP$/rows=100$',
         '-benchtime=2s', '-count=1', '-cpuprofile', str(output / 'A.cpu.pprof')], trees['A'], output / 'A.profile.log')
    run(['go', 'tool', 'pprof', '-top', str(output / 'A.cpu.pprof')], trees['A'], output / 'A.cpu.txt')
    result = {'revisions': revisions, 'fixture_sha256': fixture_hashes, 'samples_per_side': args.samples,
              'order': 'A1,B1,A2,B2,...', 'benchtime': '200ms', 'records': records, 'summary': summaries,
              'limits': 'HTTP uses the real auth/router/service/JSON handler with httptest; excludes network and HTML rendering.'}
    (output / 'results.json').write_text(json.dumps(result, indent=2) + '\n')
    print(f'Results saved to {output / "results.json"}', flush=True)
finally:
    for tree in trees.values():
        subprocess.run(['git', 'worktree', 'remove', '--force', str(tree)], cwd=repo, check=True)
    shutil.rmtree(sandbox)
