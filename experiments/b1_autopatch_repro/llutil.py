"""Small helpers for comparing LLVM 13 textual IR (.ll) files.

normalize(path) returns the function definitions of a module as a list of
instruction lines, with debug metadata replaced by the source line it points to
("@L<line>") and all other metadata / attribute-group numbers removed. Two
modules compiled from the same source in different directories normalize to
the same list.
"""
import re
import sys

LOC = re.compile(r'^!(\d+) = !DILocation\(line: (\d+)')
DBG = re.compile(r',? !dbg !(\d+)')
META_REF = re.compile(r'metadata ![0-9]+')
OTHER_MD = re.compile(r', ![a-zA-Z_.]+ ![0-9]+')   # e.g. , !tbaa !5 / , !llvm.loop !7
ATTR = re.compile(r' #[0-9]+')


def _locs(text):
    locs = {}
    for line in text.splitlines():
        m = LOC.match(line)
        if m:
            locs[m.group(1)] = m.group(2)
    return locs


def normalize(path):
    text = open(path).read()
    locs = _locs(text)
    out, inside = [], False
    for line in text.splitlines():
        if line.startswith('define '):
            inside = True
        if not inside:
            continue
        m = DBG.search(line)
        tag = f' @L{locs.get(m.group(1), "?")}' if m else ''
        line = DBG.sub('', line)
        line = META_REF.sub('metadata !?', line)
        line = OTHER_MD.sub('', line)
        line = ATTR.sub('', line)
        line = re.sub(r'\s+;.*$', '', line)          # trailing comments (preds = ...)
        if line.strip():
            out.append(line.rstrip() + tag)
        if line.startswith('}'):
            inside = False
    return out


def debug_lines(path):
    """Sorted set of source lines referenced by !dbg in function bodies."""
    return sorted({int(l.rsplit('@L', 1)[1]) for l in normalize(path)
                   if '@L' in l and l.rsplit('@L', 1)[1].isdigit()})


def count_trampolines(path):
    return sum(1 for l in normalize(path) if 'call void @TRAMPOLINE_FUNCTION()' in l)


def ir_instr_count(path):
    """Instruction lines in all function bodies (prologue included). This is our reading of
    the paper's "Hotpatch Instructions Lines (LLVM IR)" column; it matches 5 of 13 shipped
    hotpatches exactly (see EXPERIMENT_LOG.md)."""
    return sum(1 for l in normalize(path) if l.startswith('  '))


def strip_lines(norm):
    return [re.sub(r' @L[0-9?]+$', '', l) for l in norm]


def alpha_rename(norm):
    """Rename local values (%x) in order of first use, so value names do not matter."""
    names, out = {}, []
    for l in norm:
        def sub(m):
            return names.setdefault(m.group(0), f'%v{len(names)}')
        out.append(re.sub(r'%[-a-zA-Z$._0-9]+', sub, l))
    return out


def o2_canonical(path, opt='opt-13'):
    """Function bodies after `opt -O2 -strip-debug`, alpha-renamed: equal for two hotpatches
    that differ only in dead code, value names or debug info."""
    import subprocess
    import tempfile
    with tempfile.NamedTemporaryFile(suffix='.ll') as t:
        subprocess.run([opt, '-S', '-O2', '-strip-debug', path, '-o', t.name], check=True,
                       stderr=subprocess.DEVNULL)
        norm = normalize(t.name)
    # the %stack_frame type name and its struct layout are the same everywhere
    return alpha_rename(norm)


if __name__ == '__main__':
    # usage: python -I llutil.py a.ll [b.ll]   -> print normalized a, or diff a vs b
    import difflib
    a = normalize(sys.argv[1])
    if len(sys.argv) == 2:
        print('\n'.join(a))
    else:
        b = normalize(sys.argv[2])
        sys.stdout.writelines(difflib.unified_diff(
            [x + '\n' for x in a], [x + '\n' for x in b], sys.argv[1], sys.argv[2]))
