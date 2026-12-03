"""B1: reproduce the board-independent part of AutoPatch's Table 4 (CCS'24).

For each of the 13 dataset cases (inputs.csv) two runs, both with the ORIGINAL pass .so files:
  replay : AutoPatchSecondPass on the SHIPPED patchedFunc-inst.bc (isolates the analysis pass)
  source : today's patchedFunc.c -> clang-13 -O0 -g (as instrument.sh) -> AutoPatchFirstPass
           (is-patched=true) -> AutoPatchSecondPass (as analysis.sh)
Each run: hotpatch .ll compared with the shipped Results/Hotpatch_CVE_*.ll at three levels
(exact incl. source lines / exact ignoring source lines / equal after opt -O2), IR lines,
pass time (median and mean of N runs of -time-passes, 0.1 ms resolution as in the paper),
the trigger trampoline (from the traced copy of the pass, trace_pass/), and the .o size
compiled exactly as analysis.sh does (armv7e-m / cortex-m4 / -Os).

Writes results/b1/autopatch_repro.{csv,json} and results/b1/autopatch_extras.json (10021
hand-edit, 10062 second hotpatch, PCEvaluation with a regenerated hotpatch).
Needs trace_pass/LLVMAutoPatchSecondTrace.so (bash trace_pass/build.sh).
Generated files go to out/ (git-ignored). Run: python -I run.py [N]   (N timing repeats, default 30)
"""
import csv
import json
import os
import re
import shutil
import statistics
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import llutil  # noqa: E402

AP = '/opt/AutoPatch'
DATASET = f'{AP}/Testcases/CVE Dataset'
SHIPPED = f'{AP}/Testcases/Results'
LIB = os.environ['LLVM_BUILD_DIR'] + '/lib'
LLVM_BIN = os.environ['LLVM_BUILD_DIR'] + '/bin'   # LLVM 13 tools not exposed as *-13 (llvm-strip)
FIRST = f'{LIB}/LLVMAutoPatchFirst.so'
SECOND = f'{LIB}/LLVMAutoPatchSecond.so'
TRACE = f'{HERE}/trace_pass/LLVMAutoPatchSecondTrace.so'
OUT = f'{HERE}/out'
RES = f'{HERE}/../../results/b1'
N = int(sys.argv[1]) if len(sys.argv) > 1 else 30
ARM = ['--target=arm-none-eabi', '-march=armv7e-m', '-mcpu=cortex-m4']   # analysis.sh


def rng(s):
    if not s:
        return []
    a, b = map(int, s.split('-')) if '-' in s else (int(s), int(s))
    return list(range(a, b + 1))


def run(cmd, **kw):
    return subprocess.run(cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True, **kw)


def pass_ms(stderr, name):
    """Wall time (ms) of pass `name` from a -time-passes report (4 decimals in seconds)."""
    m = re.search(r'([0-9.]+) \(\s*[0-9.]+%\)\s+' + re.escape(name), stderr)
    return float(m.group(1)) * 1000 if m else None


def second_pass(so, inst_bc, row, lines, out_ll, timing=False):
    cmd = ['opt-13', '-S', '-enable-new-pm=0', '-load', so, '-patching',
           f'-func-patch-name={row["func"]}', f'-line-num-patch={",".join(map(str, lines))}',
           f'-output-dir={out_ll}', f'-cve-id={row["cve_id"]}',
           f'-type-offpatch={row["type_offpatch"]}', f'-type-patch={row["type_patch"]}']
    if timing:
        cmd.insert(5, '-time-passes')
    with open(inst_bc, 'rb') as f:
        return subprocess.run(cmd, stdin=f, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                              text=True, check=True).stderr


def first_pass(src_ll, lines, newfunc, out_ll, timing=False):
    cmd = ['opt-13', '-S', '-enable-new-pm=0', '-load', FIRST, '-instrumentcode',
           '-is-patched=true', f'-func-patch-name={newfunc}', src_ll, '-o', out_ll]
    if lines:
        cmd.insert(6, f'-line-num-patch={",".join(map(str, lines))}')
    if timing:
        cmd.insert(5, '-time-passes')
    return run(cmd).stderr


def timed(fn, name, n):
    ts = [pass_ms(fn(), name) for _ in range(n)]
    ts = [t for t in ts if t is not None]
    return dict(median_ms=statistics.median(ts), mean_ms=round(statistics.mean(ts), 3),
                min_ms=min(ts), max_ms=max(ts), n=len(ts))


def obj_info(bc, o):
    """Compile as analysis.sh does, then strip with LLVM 13 llvm-strip --strip-all: that extra
    step (not in analysis.sh) reproduces the shipped .o byte for byte, so the paper's
    "Memory (Bytes)" is the stripped size. Stripping drops .symtab and all relocations."""
    run(['clang-13', *ARM, bc, '-c', '-o', o, '-Os'])
    stripped = o[:-2] + '.stripped.o'
    shutil.copy(o, stripped)
    run([f'{LLVM_BIN}/llvm-strip', '--strip-all', stripped])
    relocs = run(['llvm-readelf', '-r', o]).stdout
    m = re.search(r"'\.rel\.text' at offset \S+ contains (\d+) entr", relocs)
    sects = run(['llvm-readelf', '-S', o]).stdout
    t = re.search(r'\] \.text\s+PROGBITS\s+\S+\s+\S+\s+(\S+)', sects)
    return dict(unstripped_bytes=os.path.getsize(o), stripped_bytes=os.path.getsize(stripped),
                text_bytes=int(t.group(1), 16), text_relocs=int(m.group(1)) if m else 0)


def compare(mine, shipped_ll, shipped_bc_ll):
    """shipped_ll: the shipped .ll (has source lines; one of them does not parse).
    shipped_bc_ll: llvm-dis of the shipped .bc (valid IR, no debug info)."""
    a, b, c = llutil.normalize(mine), llutil.normalize(shipped_ll), llutil.normalize(shipped_bc_ll)
    return dict(exact=a == b,
                exact_ignoring_lines=llutil.strip_lines(a) == llutil.strip_lines(b),
                exact_vs_shipped_bc=llutil.strip_lines(a) == llutil.strip_lines(c),
                equal_after_O2=llutil.o2_canonical(mine) == llutil.o2_canonical(shipped_bc_ll))


def trigger(inst_bc, row, lines, d):
    """Run the traced pass; return the trigger record and whether its output equals the .so's."""
    err = second_pass(TRACE, inst_bc, row, lines, f'{d}/hotpatch_traced.ll')
    m = re.search(r'AP_TRIGGER path=(\S+) kind=(\S+)(?: line=(-?\d+) block=(\S*))?', err)
    same = open(f'{d}/hotpatch_traced.ll').read() == open(f'{d}/hotpatch.ll').read()
    return dict(path=m and m.group(1), kind=m and m.group(2), line=m and m.group(3),
                block=m and m.group(4), traced_output_identical=same)


def one_run(mode, row, d, inst_bc, lines, shipped_ll, shipped_bc_ll):
    os.makedirs(d, exist_ok=True)
    hp = f'{d}/hotpatch.ll'
    second_pass(SECOND, inst_bc, row, lines, hp)
    rec = dict(mode=mode, lines=lines, **compare(hp, shipped_ll, shipped_bc_ll))
    rec['ir_lines'] = llutil.ir_instr_count(hp)
    rec['analysis_time'] = timed(lambda: second_pass(SECOND, inst_bc, row, lines, f'{d}/t.ll',
                                                     timing=True), 'Pass to calculate hotpatch', N)
    rec['trigger'] = trigger(inst_bc, row, lines, d)
    run(['llvm-as-13', hp, '-o', f'{d}/hotpatch.bc'])
    rec['obj'] = obj_info(f'{d}/hotpatch.bc', f'{d}/hotpatch.o')
    for f in ('t.ll',):
        if os.path.exists(f'{d}/{f}'):
            os.unlink(f'{d}/{f}')
    return rec


def main():
    rows = [r for r in csv.DictReader(l for l in open(f'{HERE}/inputs.csv') if not l.startswith('#'))]
    paper = {r['case']: r for r in csv.DictReader(
        l for l in open(f'{HERE}/paper_table4.csv') if not l.startswith('#'))}
    shutil.rmtree(OUT, ignore_errors=True)
    results = []
    for row in rows:
        case, cdir = row['case'], f'{DATASET}/{row["case"]}(auto)'
        shipped_ll = f'{SHIPPED}/{row["shipped_hotpatch"]}'
        base = f'{OUT}/{case}'
        rec = dict(case=case, func=row['func'], type_offpatch=row['type_offpatch'],
                   type_patch=row['type_patch'], paper=paper.get(case))
        # shipped artefacts: IR lines, .o size, and does compile+strip reproduce the shipped .o?
        os.makedirs(f'{base}/shipped', exist_ok=True)
        sbc = shipped_ll[:-3] + '.bc'
        sbc_ll = f'{base}/shipped/shipped_bc.ll'
        run(['llvm-dis-13', sbc, '-o', sbc_ll])
        ok = subprocess.run(['opt-13', '-S', '-verify', shipped_ll, '-o', '/dev/null'],
                            capture_output=True).returncode == 0
        rec['shipped'] = dict(ir_lines=llutil.ir_instr_count(shipped_ll), ll_parses=ok,
                              ll_equals_bc=llutil.strip_lines(llutil.normalize(shipped_ll))
                              == llutil.normalize(sbc_ll),
                              obj_file_bytes=os.path.getsize(shipped_ll[:-3] + '.o'),
                              recompiled=obj_info(sbc, f'{base}/shipped/recompiled.o'))
        rec['shipped']['recompiled_stripped_identical'] = (
            open(f'{base}/shipped/recompiled.stripped.o', 'rb').read()
            == open(shipped_ll[:-3] + '.o', 'rb').read())
        # replay: SecondPass on the shipped instrumented bitcode
        rec['replay'] = one_run('replay', row, f'{base}/replay', f'{cdir}/patchedFunc-inst.bc',
                                rng(row['sp_lines_shipped']), shipped_ll, sbc_ll)
        # source: today's patchedFunc.c through both passes
        d = f'{base}/source'
        os.makedirs(d, exist_ok=True)
        for f in os.listdir(cdir):
            if f.endswith(('.c', '.h')):
                shutil.copy(f'{cdir}/{f}', d)
        run(['clang-13', '-O0', '-g', '-S', '-emit-llvm', '-o', 'patchedFunc.ll', '-c',
             'patchedFunc.c'], cwd=d)
        fl, nf = rng(row['fp_lines_current']), row['fp_newfunc']
        err = first_pass(f'{d}/patchedFunc.ll', fl, nf, f'{d}/patchedFunc-inst.ll')
        n_tramp = int(re.search(r'Number of inserted Trampolines: (\d+)', err).group(1))
        ic = timed(lambda: first_pass(f'{d}/patchedFunc.ll', fl, nf, f'{d}/t-inst.ll', timing=True),
                   'Pass to instrument function call', N)
        os.unlink(f'{d}/t-inst.ll')
        run(['llvm-as-13', f'{d}/patchedFunc-inst.ll', '-o', f'{d}/patchedFunc-inst.bc'])
        rec['source'] = one_run('source', row, d, f'{d}/patchedFunc-inst.bc',
                                rng(row['sp_lines_current']), shipped_ll, sbc_ll)
        rec['source'].update(trampolines=n_tramp, instrumentation_time=ic,
                             shipped_inst_trampolines=llutil.count_trampolines(f'{cdir}/patchedFunc-inst.ll'))
        results.append(rec)
        r, s = rec['replay'], rec['source']
        print(f"{case:17s} replay: exact={r['exact']!s:5} bc={r['exact_vs_shipped_bc']!s:5} "
              f"O2eq={r['equal_after_O2']!s:5} trig={r['trigger']['kind']}/{r['trigger']['path']:11s} "
              f"AC={r['analysis_time']['median_ms']:.1f}ms | source: bc={s['exact_vs_shipped_bc']!s:5} "
              f"O2eq={s['equal_after_O2']!s:5} trig={s['trigger']['kind']} tramp={n_tramp} "
              f"IC={ic['median_ms']:.1f}ms | obj stripped={r['obj']['stripped_bytes']}B "
              f"(unstripped {r['obj']['unstripped_bytes']}B, {r['obj']['text_relocs']} relocs) "
              f"shipped={rec['shipped']['obj_file_bytes']}B "
              f"paper={rec['paper']['mem_b'] if rec['paper'] else '-'}B", flush=True)
    os.makedirs(RES, exist_ok=True)
    json.dump(results, open(f'{RES}/autopatch_repro.json', 'w'), indent=1)
    write_csv(results)
    extras(results)
    summary(results)


def summary(results):
    """Aggregates vs. the paper's Table 4 and text (written to results/b1/autopatch_summary.json)."""
    ex = json.load(open(f'{RES}/autopatch_extras.json'))
    n = len(results)
    p = [r['paper'] for r in results]
    rp = [r['replay'] for r in results]
    src = [r['source'] for r in results]
    mem_ours = {r['case']: r['replay']['obj']['stripped_bytes'] for r in results}
    mem_ours['CVE-2020-10021'] = ex['10021_hand_edited']['obj']['stripped_bytes']   # hand-edited
    mem_ours['CVE-2020-10062'] = ex['10062_2']['sum_with_10062_stripped']           # 2 hotpatches
    s = dict(
        n_cases=n,
        hotpatch_generated=sum(1 for r in rp if r['ir_lines'] > 0),
        replay_exact_vs_shipped_ll=sum(r['exact'] for r in rp),
        replay_exact_vs_shipped_ll_or_bc=sum(r['exact'] or r['exact_vs_shipped_bc'] for r in rp),
        replay_equal_after_O2=sum(r['equal_after_O2'] for r in rp),
        source_exact_vs_shipped_bc=sum(r['exact_vs_shipped_bc'] for r in src),
        source_equal_after_O2=sum(r['equal_after_O2'] for r in src),
        trigger_matches_paper_replay=sum(r['trigger']['kind'] == q['trigger'] for r, q in zip(rp, p)),
        trigger_matches_paper_source=sum(r['trigger']['kind'] == q['trigger'] for r, q in zip(src, p)),
        traced_pass_output_identical=sum(r['trigger']['traced_output_identical'] for r in rp + src),
        ir_lines_equal_paper=sum(r['ir_lines'] == int(q['ir_lines']) for r, q in zip(rp, p)),
        ir_lines_within_1_of_paper=sum(abs(r['ir_lines'] - int(q['ir_lines'])) <= 1 for r, q in zip(rp, p)),
        mem_stripped_equal_paper_direct=sum(r['obj']['stripped_bytes'] == int(q['mem_b']) for r, q in zip(rp, p)),
        mem_equal_paper_after_explained_cases=sum(mem_ours[r['case']] == int(r['paper']['mem_b']) for r in results),
        hotpatches_with_text_relocations=sum(r['obj']['text_relocs'] > 0 for r in rp),
        shipped_obj_equals_stripped_recompile=sum(r['shipped']['recompiled_stripped_identical'] for r in results),
        analysis_ms=dict(paper_mean=round(statistics.mean(float(q['analysis_ms']) for q in p), 3),
                         paper_max=max(float(q['analysis_ms']) for q in p),
                         ours_replay_mean_of_means=round(statistics.mean(r['analysis_time']['mean_ms'] for r in rp), 3),
                         ours_replay_max_median=max(r['analysis_time']['median_ms'] for r in rp),
                         ours_source_mean_of_means=round(statistics.mean(r['analysis_time']['mean_ms'] for r in src), 3)),
        instrumentation_ms=dict(paper_mean=0.15,
                                ours_mean_of_means=round(statistics.mean(r['instrumentation_time']['mean_ms'] for r in src), 3)),
        pc_evaluation_10021=dict(shipped_ok=ex['pc_evaluation_10021']['shipped']['success'],
                                 regenerated_ok=ex['pc_evaluation_10021']['regenerated']['success'],
                                 same_output=ex['pc_evaluation_10021']['same_output']),
        host_probe_as_expected=f"{sum(r['got'] == r['expected'] for r in ex['host_probe'])}/{len(ex['host_probe'])}",
        timing_repeats=N,
        host_cpu=next((l.split(':', 1)[1].strip() for l in open('/proc/cpuinfo')
                       if l.startswith('model name')), '?')
    )
    json.dump(s, open(f'{RES}/autopatch_summary.json', 'w'), indent=1)
    print(json.dumps(s, indent=1))


def extras(results):
    """Checks that explain the two Table 4 memory values our stripped size does not hit
    directly, plus AutoPatch's own PC evaluation with our regenerated hotpatch."""
    ex, d = {}, f'{OUT}/extras'
    os.makedirs(d, exist_ok=True)
    by = {r['case']: r for r in results}
    # (1) 10021: the shipped .ll is hand-edited (dead `load n` deleted, numbering gap left).
    #     Renumber it so it parses, then compile + strip.
    txt = re.sub(r'%([0-9]+)\b', r'%t\1', open(f'{SHIPPED}/Hotpatch_CVE_10021.ll').read())
    open(f'{d}/10021_hand_edited.ll', 'w').write(txt)
    run(['llvm-as-13', f'{d}/10021_hand_edited.ll', '-o', f'{d}/10021_hand_edited.bc'])
    o = obj_info(f'{d}/10021_hand_edited.bc', f'{d}/10021_hand_edited.o')
    ex['10021_hand_edited'] = dict(obj=o, shipped_obj_bytes=os.path.getsize(f'{SHIPPED}/Hotpatch_CVE_10021.o'),
                                   paper_mem_b=528,
                                   unstripped_equals_shipped_obj=open(f'{d}/10021_hand_edited.o', 'rb').read()
                                   == open(f'{SHIPPED}/Hotpatch_CVE_10021.o', 'rb').read())
    # (2) 10062: second hotpatch (line 38, `length > MQTT_MAX_PAYLOAD_SIZE`), shipped as 10062_2.
    row = dict(func='packet_length_decode', cve_id='10062_2', type_offpatch='filter', type_patch='drop')
    inst = f'{DATASET}/CVE-2020-10062(auto)/patchedFunc-inst.bc'
    rd = f'{d}/10062_2'
    os.makedirs(rd, exist_ok=True)
    run(['llvm-dis-13', f'{SHIPPED}/Hotpatch_CVE_10062_2.bc', '-o', f'{rd}/shipped_bc.ll'])
    second_pass(SECOND, inst, row, [38, 39, 40], f'{rd}/hotpatch.ll')
    sh = obj_info(f'{SHIPPED}/Hotpatch_CVE_10062_2.bc', f'{rd}/shipped_recompiled.o')
    ex['10062_2'] = dict(lines=[38, 39, 40], **compare(f'{rd}/hotpatch.ll',
                                                      f'{SHIPPED}/Hotpatch_CVE_10062_2.ll', f'{rd}/shipped_bc.ll'),
                         trigger=trigger(inst, row, [38, 39, 40], rd),
                         shipped_obj_bytes=os.path.getsize(f'{SHIPPED}/Hotpatch_CVE_10062_2.o'),
                         shipped_recompiled_stripped_bytes=sh['stripped_bytes'],
                         sum_with_10062_stripped=by['CVE-2020-10062']['replay']['obj']['stripped_bytes']
                         + sh['stripped_bytes'], paper_mem_b_10062=780)
    # (3) PCEvaluation/Script.sh (LLVM 13 as clang/llvm-link/llc, as the authors ran it), once with
    #     the shipped Hotpatch_CVE_10021.bc and once with our regenerated (replay) one.
    env = dict(os.environ, PATH=f'{LLVM_BIN}:{os.environ["PATH"]}')
    pc = {}
    for tag, bc in (('shipped', f'{SHIPPED}/Hotpatch_CVE_10021.bc'),
                    ('regenerated', f'{OUT}/CVE-2020-10021/replay/hotpatch.bc')):
        w = f'{d}/pc_{tag}'
        shutil.copytree(f'{AP}/PCEvaluation', w)
        for f in ('my_program', 'linked.bc', 'linked.o', 'test.bc'):
            os.unlink(f'{w}/{f}')
        shutil.copy(bc, f'{w}/Hotpatch_CVE_10021.bc')
        p = subprocess.run(['bash', 'Script.sh'], cwd=w, env=env, capture_output=True, text=True)
        out = [l for l in p.stdout.splitlines() if not l.startswith('Hotpatch overhead')]
        pc[tag] = dict(returncode=p.returncode, stdout_without_timing=out,
                       success='Process is successful' in p.stdout)
    pc['same_output'] = pc['shipped']['stdout_without_timing'] == pc['regenerated']['stdout_without_timing']
    ex['pc_evaluation_10021'] = pc
    # (4) host probe of two regenerated hotpatches with benign / malicious frames (pc_probe.c)
    w = f'{d}/probe'
    os.makedirs(w, exist_ok=True)
    run(['clang', '-emit-llvm', '-c', f'{HERE}/pc_probe.c', '-o', f'{w}/probe.bc'], env=env)
    run(['llvm-link', f'{w}/probe.bc', f'{OUT}/CVE-2020-10023/replay/hotpatch.bc',
         f'{OUT}/CVE-2020-10062/replay/hotpatch.bc', '-o', f'{w}/linked.bc'], env=env)
    run(['llc', '-filetype=obj', f'{w}/linked.bc', '-o', f'{w}/linked.o'], env=env)
    run(['clang', f'{w}/linked.o', '-o', f'{w}/probe'], env=env)
    rows = list(csv.DictReader(run([f'{w}/probe']).stdout.splitlines()))
    names = {'0': 'PASS', '1': 'DROP', '2': 'REDIRECT'}
    for r in rows:
        r['got'] = names[r['op']]
    ex['host_probe'] = rows
    json.dump(ex, open(f'{RES}/autopatch_extras.json', 'w'), indent=1)
    e1, e2 = ex['10021_hand_edited'], ex['10062_2']
    print(f"extras: 10021 hand-edited -> stripped {e1['obj']['stripped_bytes']}B (paper 528), unstripped "
          f"== shipped .o: {e1['unstripped_equals_shipped_obj']} | 10062_2 O2eq={e2['equal_after_O2']} "
          f"trig={e2['trigger']['kind']} {e2['shipped_recompiled_stripped_bytes']}B, sum="
          f"{e2['sum_with_10062_stripped']}B (paper 780) | PCEvaluation shipped ok={pc['shipped']['success']} "
          f"regenerated ok={pc['regenerated']['success']} same output={pc['same_output']}")
    for r in rows:
        print(f"  probe: {r['call']:26s} expected {r['expected']:4s} got {r['got']}")


def write_csv(results):
    cols = ['case', 'func', 'type_offpatch', 'type_patch',
            'paper_trigger', 'replay_trigger', 'source_trigger', 'trigger_path', 'traced_output_identical',
            'replay_exact', 'replay_exact_vs_shipped_bc', 'replay_equal_after_O2',
            'source_exact_ignoring_lines', 'source_exact_vs_shipped_bc', 'source_equal_after_O2',
            'paper_analysis_ms', 'replay_analysis_ms_median', 'replay_analysis_ms_mean',
            'source_analysis_ms_median', 'source_instrument_ms_median', 'source_instrument_ms_mean',
            'source_trampolines', 'shipped_inst_trampolines',
            'paper_ir_lines', 'shipped_ir_lines', 'replay_ir_lines', 'source_ir_lines',
            'shipped_ll_parses', 'shipped_ll_equals_bc',
            'paper_mem_b', 'shipped_obj_bytes', 'shipped_recompiled_stripped_identical',
            'replay_obj_stripped_bytes', 'source_obj_stripped_bytes', 'replay_obj_unstripped_bytes',
            'replay_text_bytes', 'replay_text_relocs']
    with open(f'{RES}/autopatch_repro.csv', 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow(cols)
        for r in results:
            p, rp, s, sh = r['paper'] or {}, r['replay'], r['source'], r['shipped']
            w.writerow([r['case'], r['func'], r['type_offpatch'], r['type_patch'],
                        p.get('trigger'), rp['trigger']['kind'], s['trigger']['kind'], rp['trigger']['path'],
                        rp['trigger']['traced_output_identical'] and s['trigger']['traced_output_identical'],
                        rp['exact'], rp['exact_vs_shipped_bc'], rp['equal_after_O2'],
                        s['exact_ignoring_lines'], s['exact_vs_shipped_bc'], s['equal_after_O2'],
                        p.get('analysis_ms'), rp['analysis_time']['median_ms'], rp['analysis_time']['mean_ms'],
                        s['analysis_time']['median_ms'], s['instrumentation_time']['median_ms'],
                        s['instrumentation_time']['mean_ms'],
                        s['trampolines'], s['shipped_inst_trampolines'],
                        p.get('ir_lines'), sh['ir_lines'], rp['ir_lines'], s['ir_lines'],
                        sh['ll_parses'], sh['ll_equals_bc'],
                        p.get('mem_b'), sh['obj_file_bytes'], sh['recompiled_stripped_identical'],
                        rp['obj']['stripped_bytes'], s['obj']['stripped_bytes'],
                        rp['obj']['unstripped_bytes'], rp['obj']['text_bytes'], rp['obj']['text_relocs']])


if __name__ == '__main__':
    main()
