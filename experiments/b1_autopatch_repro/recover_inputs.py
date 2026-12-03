"""B1 step 1: recover the inputs the AutoPatch authors typed into instrument.sh /
analysis.sh, which the artifact does not record.

For every shipped hotpatch (Testcases/Results/Hotpatch_CVE_*.ll) we know the
patched function (DISubprogram) and the response (op codes: 1 = drop, 2 =
redirect, none = only op=0). We do not know the official-patch line numbers or
filter/replace. We search every contiguous line range [a, b] inside the
function x {filter, replace}, run the ORIGINAL AutoPatchSecondPass .so on the
SHIPPED patchedFunc-inst.bc, and keep the inputs whose output is identical
(after llutil.normalize, which keeps source lines) to the shipped hotpatch.

The FirstPass inputs for the 4 cases where they matter were found by diffing
the shipped -inst.ll against an is-patched=false run (see EXPERIMENT_LOG.md);
they are checked here too: FirstPass(shipped patchedFunc.ll, inputs) must equal
the shipped patchedFunc-inst.ll.

Writes results/b1/recovered_inputs.json. Run: python -I recover_inputs.py
"""
import concurrent.futures as cf
import json
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import llutil  # noqa: E402

AP = '/opt/AutoPatch'
DATASET = f'{AP}/Testcases/CVE Dataset'
RESULTS = f'{AP}/Testcases/Results'
LIB = os.environ['LLVM_BUILD_DIR'] + '/lib'
OUT = os.path.join(os.path.dirname(__file__), '../../results/b1/recovered_inputs.json')

# FirstPass inputs (shipped-source line numbers) recovered from the -inst.ll diff.
FIRST_PASS = {
    'CVE-2018-16528_1': dict(lines=[21], newfunc='map_save_val'),
    'CVE-2018-16528_2': dict(lines=[18], newfunc='map_get_val'),
    'CVE-2020-10023': dict(lines=[45], newfunc='memmove'),
    'CVE-2020-10063': dict(lines=[49], newfunc=''),
}


def shipped_hotpatches():
    """Map each shipped hotpatch .ll to its dataset case, function, response."""
    rows = []
    for f in sorted(os.listdir(RESULTS)):
        if not f.endswith('.ll'):
            continue
        text = open(f'{RESULTS}/{f}').read()
        case = re.search(r'CVE-Lists/(CVE-[0-9_-]+)\(auto\)', text).group(1)
        func = re.search(r'DISubprogram\(name: "([^"]+)"', text).group(1)
        hp_fn = re.search(r'define i64 @filter_(\w+)', text).group(1)
        ops = set(re.findall(r'store i32 (\d+), i32\* %op', text))
        resp = 'drop' if '1' in ops else 'redirect' if '2' in ops else 'none'
        rows.append(dict(shipped=f, case=case, func=func, cve_id=hp_fn, type_patch=resp))
    return rows


def run_second(inst_bc, func, lines, offpatch, resp, cve_id, workdir):
    out = tempfile.mktemp(suffix='.ll', dir=workdir)
    cmd = ['opt-13', '-S', '-enable-new-pm=0', '-load', f'{LIB}/LLVMAutoPatchSecond.so',
           '-patching', f'-func-patch-name={func}', f'-line-num-patch={",".join(map(str, lines))}',
           f'-output-dir={out}', f'-cve-id={cve_id}', f'-type-offpatch={offpatch}',
           f'-type-patch={resp}']
    with open(inst_bc, 'rb') as fin:
        p = subprocess.run(cmd, stdin=fin, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                           timeout=60)
    if p.returncode != 0 or not os.path.exists(out):
        return None
    norm = llutil.normalize(out)
    os.unlink(out)
    return norm


def run_first(src_ll, lines, newfunc, out):
    cmd = ['opt-13', '-S', '-enable-new-pm=0', '-load', f'{LIB}/LLVMAutoPatchFirst.so',
           '-instrumentcode', '-is-patched=true', f'-func-patch-name={newfunc}', src_ll, '-o', out]
    if lines:
        cmd.insert(-3, f'-line-num-patch={",".join(map(str, lines))}')
    subprocess.run(cmd, check=True, stderr=subprocess.DEVNULL)


def func_line_span(ll, func):
    """(first, last) source line of `func` in a shipped .ll (from its !dbg tags)."""
    text = open(ll).read()
    first = int(re.search(rf'DISubprogram\(name: "{func}".*?line: (\d+)', text).group(1))
    body, inside = [], False
    for l in llutil.normalize(ll):
        if l.startswith('define'):
            inside = f'@{func}(' in l
        elif inside and '@L' in l and l.rsplit('@L', 1)[1].isdigit():
            body.append(int(l.rsplit('@L', 1)[1]))
    return first, max(body)


def recover(row, workdir):
    case_dir = f'{DATASET}/{row["case"]}(auto)'
    inst_bc = f'{case_dir}/patchedFunc-inst.bc'
    want = llutil.normalize(f'{RESULTS}/{row["shipped"]}')
    lo, hi = func_line_span(f'{case_dir}/patchedFunc.ll', row['func'])
    jobs = [(list(range(a, b + 1)), off) for a in range(lo, hi + 1)
            for b in range(a, hi + 1) for off in ('filter', 'replace')]
    matches = []
    with cf.ThreadPoolExecutor(max_workers=16) as ex:
        futs = {ex.submit(run_second, inst_bc, row['func'], lines, off, row['type_patch'],
                          row['cve_id'], workdir): (lines, off) for lines, off in jobs}
        for fut in cf.as_completed(futs):
            if fut.result() == want:
                lines, off = futs[fut]
                matches.append(dict(lines=[lines[0], lines[-1]], offpatch=off))
    matches.sort(key=lambda m: (m['lines'][1] - m['lines'][0], m['offpatch'] != 'filter',
                                m['lines'][0]))
    fp = FIRST_PASS.get(row['case'], dict(lines=[], newfunc=''))
    # Prefer the shortest range that also contains the FirstPass patch lines.
    consistent = [m for m in matches
                  if all(m['lines'][0] <= l <= m['lines'][1] for l in fp['lines'])]
    best = (consistent or matches or [None])[0]
    return dict(row, search_span=[lo, hi], n_tried=len(jobs), n_matches=len(matches),
                matches=matches, best=best, best_consistent_with_firstpass=bool(consistent),
                first_pass=fp)


def check_first_pass(case, workdir):
    case_dir = f'{DATASET}/{case}(auto)'
    fp = FIRST_PASS.get(case, dict(lines=[], newfunc=''))
    out = f'{workdir}/{case}-inst.ll'
    run_first(f'{case_dir}/patchedFunc.ll', fp['lines'], fp['newfunc'], out)
    return llutil.normalize(out) == llutil.normalize(f'{case_dir}/patchedFunc-inst.ll')


def main():
    with tempfile.TemporaryDirectory() as wd:
        rows = shipped_hotpatches()
        cases = sorted({r['case'] for r in rows})
        fp_ok = {c: check_first_pass(c, wd) for c in cases}
        res = []
        for r in rows:
            rec = recover(r, wd)
            rec['first_pass_reproduces_shipped_inst'] = fp_ok[r['case']]
            res.append(rec)
            b = rec['best']
            print(f"{r['shipped']:26s} {r['func']:28s} {r['type_patch']:8s} matches={rec['n_matches']:4d}/"
                  f"{rec['n_tried']:<5d} best={b and (b['lines'], b['offpatch'])} "
                  f"FP-ok={fp_ok[r['case']]}", flush=True)
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    json.dump(res, open(OUT, 'w'), indent=1)


if __name__ == '__main__':
    main()
